#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""security-scan · L1 静态快检

只跑 rules.json 里 l1=true 的高置信规则，面向「刚写入的这段代码」，秒级返回。
两种用法：

  1) 手动检查单个文件
     python l1_check.py --file src/foo.py

  2) 作为 Claude Code 的 PostToolUse 钩子（从标准输入读取钩子负载）
     python l1_check.py
     命中时以退出码 2 + stderr 把提示回流给模型，在下一轮改动里处理；
     未命中则静默退出 0。安装方式见 install_l1_hook.py。

设计约束：钩子在每次写文件后都会跑，任何异常都必须静默退出 0，绝不能打断会话。
"""

import argparse
import json
import os
import re
import sys

sys.dont_write_bytecode = True  # 钩子每次写文件都会跑，不要在技能目录里落 __pycache__

# Windows 控制台默认用本地码页，强制 UTF-8，否则回流给模型的中文提示会乱码
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from collect_scope import detect_language, SKIP_DIRS  # noqa: E402

MAX_REPORTED = 10
# 测试与样例路径里的「凭据」多数是假数据，只在这些路径下跳过 secret 类规则
TEST_PATH_RE = re.compile(
    r"(?:^|[/\\])(?:tests?|spec|__tests__|fixtures?|examples?|mocks?|testdata)[/\\]"
    r"|(?:_test|\.test|\.spec|Test|Tests)\.[A-Za-z0-9]+$"
)


def load_l1_rules():
    from prefilter import load_rules  # 复用同一套规则加载与编译逻辑
    rules, _broken = load_rules(os.path.join(HERE, "rules.json"), l1_only=True)
    return rules


def load_project_l1_context(project_root):
    """加载项目级 L1 配置：额外规则、ignore 与 allow。"""
    from prefilter import load_project_config, load_rule_sets
    cfg, error = load_project_config(project_root)
    default_rules = os.path.join(HERE, "rules.json")
    custom = []
    for item in cfg.get("rules") or []:
        path = item if os.path.isabs(item) else os.path.join(project_root, item)
        if os.path.isfile(path):
            custom.append(path)
    rules, broken = load_rule_sets([default_rules] + custom, l1_only=True)
    return {"config": cfg, "error": error, "rules": rules, "broken": broken}


def scan_text(rules, language, text, is_test_path, rel_path="", first_line=1):
    """对文本逐行套用 L1 规则，返回候选点字典列表。"""
    from prefilter import fingerprint_for, rules_for_language
    applicable = rules_for_language(rules, language)
    hits = []
    for idx, raw in enumerate(text.splitlines(), start=first_line):
        line = raw.strip()
        if not line:
            continue
        for rule in applicable:
            if is_test_path and rule["kind"] == "secret":
                continue
            if not rule["_re"].search(raw):
                continue
            if rule["_exclude_re"] and rule["_exclude_re"].search(raw):
                continue
            hits.append({
                "file": rel_path,
                "line": idx,
                "kind": rule["kind"],
                "rule_id": rule["id"],
                "fingerprint": fingerprint_for(rule["id"], rel_path, idx),
                "category": rule.get("category", ""),
                "cwe": rule.get("cwe", ""),
                "note": rule.get("note", ""),
                "snippet": line,
                "_rule": rule,
            })
    return hits


def format_hit(path, line_no, rule, line_text, mask):
    from prefilter import mask_secret
    shown = line_text
    if rule["kind"] == "secret" and mask:
        match = rule["_re"].search(line_text)
        if match:
            shown = mask_secret(line_text, (match.start(), match.end()))
    if len(shown) > 160:
        shown = shown[:160] + " …"
    tag = rule.get("category") or rule["kind"]
    cwe = (" · " + rule["cwe"]) if rule.get("cwe") else ""
    return "  %s:%d [%s%s] %s\n      %s" % (path, line_no, tag, cwe, rule.get("note", ""), shown)


def format_candidate(hit, mask=True):
    return format_hit(hit["file"], hit["line"], hit["_rule"], hit["snippet"], mask)


def find_project_root(start):
    """从当前目录向上找项目根；优先 `.security-scan.json`，其次 `.git`。"""
    current = os.path.abspath(start or os.getcwd())
    first_git = None
    while True:
        if os.path.isfile(os.path.join(current, ".security-scan.json")):
            return current
        if os.path.isdir(os.path.join(current, ".git")) or os.path.isfile(os.path.join(current, ".git")):
            if first_git is None:
                first_git = current
        parent = os.path.dirname(current)
        if parent == current:
            return first_git or os.path.abspath(start or os.getcwd())
        current = parent


def apply_project_l1_config(hits, project_root, context=None):
    """按项目配置过滤 ignore/allow，返回 (保留命中, 被豁免数, 配置错误)。"""
    from prefilter import allow_hit, ignored_by_config
    if context is None:
        context = load_project_l1_context(project_root)
    cfg = context["config"]
    kept = []
    suppressed = 0
    for hit in hits:
        if ignored_by_config(hit.get("file"), cfg.get("ignore_paths")):
            suppressed += 1
            continue
        if allow_hit(hit, cfg.get("allow")):
            suppressed += 1
            continue
        kept.append(hit)
    return kept, suppressed, context["error"], context["rules"]


TEXT_KEYS = (
    "content", "new_string", "newString", "new_str", "newText",
    "new_text", "new_source", "file_text",
)
PATCH_FILE_RE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File:\s*(.+?)\s*$")


def hook_text(tool_input):
    """取出本轮写入文本；兼容 Codex apply_patch、Claude Write/Edit 与 Devin str_replace_editor。"""
    if not isinstance(tool_input, dict):
        return ""
    parts = []

    command = tool_input.get("command")
    if isinstance(command, list):
        command = "\n".join(str(x) for x in command)
    if isinstance(command, str) and command:
        parts.append(command)

    for key in ("patch", "diff", "input") + TEXT_KEYS:
        value = tool_input.get(key)
        if isinstance(value, str) and value:
            parts.append(value)

    edits = tool_input.get("edits") or tool_input.get("changes") or tool_input.get("replacements")
    if isinstance(edits, list):
        for edit in edits:
            if not isinstance(edit, dict):
                continue
            for key in TEXT_KEYS:
                value = edit.get(key)
                if isinstance(value, str) and value:
                    parts.append(value)
                    break
    return "\n".join(parts)


def parse_apply_patch(text):
    """解析 apply_patch 文本，返回 [{"path", "is_delete", "added"}]。

    只关心 + 新增行；Delete File 只用于避免把删除内容当新增内容误报。
    """
    if "*** Begin Patch" not in text and not PATCH_FILE_RE.search(text):
        return None
    sections = []
    current = None
    for line in text.splitlines():
        match = PATCH_FILE_RE.match(line)
        if match:
            current = {
                "path": match.group(1).strip(),
                "is_delete": line.startswith("*** Delete File:"),
                "added": [],
            }
            sections.append(current)
            continue
        if line.startswith("*** End Patch"):
            current = None
            continue
        if line.startswith("*** Move to:") and current is not None:
            moved = line.split(":", 1)[1].strip()
            if moved:
                current["path"] = moved
            continue
        if current is not None and line.startswith("+") and not line.startswith("+++"):
            current["added"].append(line[1:])
    return sections or None


def patch_file_paths(text):
    sections = parse_apply_patch(text) or []
    return [section["path"] for section in sections if section.get("path")]


def scan_patch_sections(rules, sections, cwd):
    """按补丁中的文件段扫描新增行，返回候选点字典列表。"""
    hits = []
    for section in sections:
        if section.get("is_delete"):
            continue
        rel_path = section.get("path") or ""
        if not rel_path:
            continue
        abs_path = rel_path if os.path.isabs(rel_path) else os.path.abspath(os.path.join(cwd, rel_path))
        if not os.path.isfile(abs_path):
            continue
        rel_parts = abs_path.replace("\\", "/").split("/")
        if any(part in SKIP_DIRS for part in rel_parts[:-1]):
            continue
        try:
            with open(abs_path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError:
            continue
        language = detect_language(abs_path)
        added_lines = {line.strip() for line in section.get("added") or [] if line.strip()}
        if not added_lines:
            continue
        is_test = bool(TEST_PATH_RE.search(abs_path.replace("\\", "/")))
        try:
            shown = os.path.relpath(abs_path, cwd).replace("\\", "/")
        except ValueError:
            shown = abs_path.replace("\\", "/")
        for hit in scan_text(rules, language, content, is_test, rel_path=shown):
            if hit["snippet"] in added_lines:
                hits.append(hit)
    return hits


def new_text_from_hook(tool_input, tool_name):
    """旧版文本入口：取本轮实际写入的新增文本。"""
    return hook_text(tool_input)


def run_hook():
    """钩子模式：读 stdin 负载，只检查本轮写入的内容。"""
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0

    tool_input = payload.get("tool_input") or {}
    cwd = payload.get("cwd") or os.getcwd()
    new_text = hook_text(tool_input)
    if not new_text.strip():
        return 0

    sections = parse_apply_patch(new_text)
    project_root = find_project_root(cwd)
    context = load_project_l1_context(project_root)
    rules = context["rules"]
    hits = []
    if sections:
        hits = scan_patch_sections(rules, sections, cwd)
    else:
        file_path = tool_input.get("file_path") or tool_input.get("notebook_path")
        if not file_path or not os.path.isfile(file_path):
            return 0

        rel_parts = os.path.abspath(file_path).replace("\\", "/").split("/")
        if any(part in SKIP_DIRS for part in rel_parts[:-1]):
            return 0

        language = detect_language(file_path)
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError:
            return 0

        # 只保留出现在本轮写入内容里的行，行号仍以磁盘文件为准
        new_lines = {ln.strip() for ln in new_text.splitlines() if ln.strip()}
        is_test = bool(TEST_PATH_RE.search(file_path.replace("\\", "/")))
        try:
            shown_path = os.path.relpath(file_path, cwd).replace("\\", "/")
        except ValueError:
            shown_path = file_path.replace("\\", "/")
        file_hits = [h for h in scan_text(rules, language, content, is_test, rel_path=shown_path)
                     if h["snippet"] in new_lines]
        hits = []
        for hit in file_hits:
            hit["file"] = shown_path
            hits.append(hit)

    hits, suppressed, config_error, _rules = apply_project_l1_config(hits, project_root, context)

    if not hits:
        if suppressed:
            print("[security-scan · L1] 本轮命中的 %d 处高危模式已被 .security-scan.json 定向豁免。" % suppressed,
                  file=sys.stderr)
        return 0

    lines = ["[security-scan · L1] 本轮写入的代码命中 %d 处高危模式，请在下一轮改动中处理："
             % len(hits)]
    for hit in hits[:MAX_REPORTED]:
        lines.append(format_candidate(hit, mask=True))
    if len(hits) > MAX_REPORTED:
        lines.append("  …另有 %d 处未列出。" % (len(hits) - MAX_REPORTED))
    lines.append("L1 只做模式匹配，命中不等于漏洞：确认输入是否可控、调用是否真的抵达汇聚点后再决定改不改。")
    lines.append("需要完整的语义与数据流分析时，改用 security-scan 技能的 L2 / L3 模式。")
    if suppressed:
        lines.append("另有 %d 处命中被项目 .security-scan.json 定向豁免。" % suppressed)
    if config_error:
        lines.append("配置提示：%s" % config_error)
    print("\n".join(lines), file=sys.stderr)
    return 2  # 退出码 2：把提示回流给模型


def run_manual(paths):
    """手动模式：整份文件跑 L1 规则，输出给人看。"""
    from collect_scope import detect_language
    rules = load_l1_rules()
    total = 0
    for path in paths:
        if not os.path.isfile(path):
            print("文件不存在：%s" % path)
            continue
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
        is_test = bool(TEST_PATH_RE.search(path.replace("\\", "/")))
        hits = scan_text(rules, detect_language(path), content, is_test)
        total += len(hits)
        if not hits:
            print("%s：未命中 L1 高危模式。" % path)
            continue
        print("%s：命中 %d 处" % (path, len(hits)))
        shown = path.replace("\\", "/")
        for hit in hits:
            hit["file"] = shown
            print(format_candidate(hit, mask=True))
    if total:
        print("\nL1 只做模式匹配，命中不等于漏洞。需要语义与数据流判定请走 L2 / L3。")
    return 0


def main():
    parser = argparse.ArgumentParser(description="security-scan L1 静态快检")
    parser.add_argument("--file", action="append", default=[], help="手动检查的文件，可重复")
    args = parser.parse_args()

    if args.file:
        return run_manual(args.file)
    return run_hook()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException:  # 钩子里的任何意外都不应打断会话
        sys.exit(0)
