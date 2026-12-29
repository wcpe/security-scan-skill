#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""security-scan · 规则预筛

在给定范围内用 rules.json 定位 source / sink / sanitizer / secret / config 候选点。
输出的是**待查线索**，不是结论——命中与否都不构成漏洞判定，判定由主 Agent 读代码完成。

用法：
  python prefilter.py --scope scope.json --out candidates.json
  python prefilter.py --path src/a.py --path src/b.js
  可选：--repo <目录> --l1-only --max-candidates 2000
"""

import argparse
import fnmatch
import hashlib
import json
import os
import re
import sys
from datetime import datetime

sys.dont_write_bytecode = True  # 不在技能目录里落 __pycache__

# Windows 控制台默认用本地码页，强制 UTF-8 以免中文输出乱码
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_RULES = os.path.join(HERE, "rules.json")
SNIPPET_MAX = 200
DEFAULT_MAX_CANDIDATES = 2000
CONFIG_NAME = ".security-scan.json"

# 与 collect_scope.py 保持一致的扩展名映射，供 --path 直接传文件时使用
sys.path.insert(0, HERE)
try:
    from collect_scope import detect_language, count_lines  # noqa: E402
except ImportError:  # 脚本被单独拷走时的降级路径
    def detect_language(_path):
        return "other"

    def count_lines(_path):
        return 0


def load_rules(rules_path, l1_only):
    """加载并编译规则；正则非法的规则跳过并记录。"""
    with open(rules_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    compiled, broken = [], []
    for rule in data.get("rules", []):
        if l1_only and not rule.get("l1"):
            continue
        try:
            rule = dict(rule)
            rule["_re"] = re.compile(rule["pattern"])
            rule["_exclude_re"] = re.compile(rule["exclude"]) if rule.get("exclude") else None
        except (re.error, KeyError) as exc:
            broken.append({"id": rule.get("id", "?"), "error": str(exc)})
            continue
        compiled.append(rule)
    return compiled, broken


def load_rule_sets(rule_paths, l1_only):
    """加载默认与项目自定义规则；同 id 以后加载的项目规则覆盖默认规则。"""
    merged = {}
    broken = []
    order = []
    for rule_path in rule_paths:
        rules, errors = load_rules(rule_path, l1_only)
        broken.extend(errors)
        for rule in rules:
            rid = rule.get("id")
            if rid not in merged:
                order.append(rid)
            merged[rid] = rule
    return [merged[rid] for rid in order if rid in merged], broken


def load_project_config(repo):
    """读取项目根 `.security-scan.json`。

    支持字段：rules（字符串或数组，项目自定义规则文件）、ignore_paths（glob）、
    allow（rule+path 或 fingerprint，必须写 reason）。配置损坏时不中断扫描，
    只在输出里记录 config_error。
    """
    cfg = {"rules": [], "ignore_paths": [], "allow": []}
    path = os.path.join(repo, CONFIG_NAME)
    if not os.path.isfile(path):
        return cfg, None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        return cfg, "%s 解析失败：%s" % (CONFIG_NAME, exc)
    if not isinstance(data, dict):
        return cfg, "%s 必须是 JSON object" % CONFIG_NAME
    rules = data.get("rules", [])
    if isinstance(rules, str):
        rules = [rules]
    ignore_paths = data.get("ignore_paths", [])
    if isinstance(ignore_paths, str):
        ignore_paths = [ignore_paths]
    allow = data.get("allow", [])
    cfg["rules"] = [str(item) for item in rules if isinstance(item, str) and item]
    cfg["ignore_paths"] = [str(item) for item in ignore_paths if isinstance(item, str) and item]
    cfg["allow"] = [item for item in allow if isinstance(item, dict) and item.get("reason")]
    invalid_allow = len(allow) - len(cfg["allow"]) if isinstance(allow, list) else 0
    error = "%s 有 %d 条 allow 缺 reason 或不是对象，已忽略" % (CONFIG_NAME, invalid_allow) if invalid_allow else None
    return cfg, error


def normalize_rel(path):
    return str(path or "").replace("\\", "/").lstrip("./")


def ignored_by_config(rel_path, patterns):
    rel = normalize_rel(rel_path)
    return any(fnmatch.fnmatch(rel, pattern) for pattern in patterns or [])


def fingerprint_for(rule_id, rel_path, line_no):
    raw = "%s|%s|%s" % (rule_id, normalize_rel(rel_path), line_no)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def allow_hit(candidate, allow_entries):
    for entry in allow_entries or []:
        rule = entry.get("rule") or entry.get("rule_id")
        if rule and rule != candidate.get("rule_id"):
            continue
        paths = entry.get("path", [])
        if isinstance(paths, str):
            paths = [paths]
        if paths and not any(fnmatch.fnmatch(normalize_rel(candidate.get("file")), pattern) for pattern in paths):
            continue
        fingerprint = entry.get("fingerprint")
        if fingerprint and fingerprint != candidate.get("fingerprint"):
            continue
        if rule or paths or fingerprint:
            return entry
    return None


def rules_for_language(rules, language):
    """挑出适用于该语言的规则：语言精确匹配或标注为 any。"""
    return [r for r in rules if "any" in r["lang"] or language in r["lang"]]


def mask_secret(text, span):
    """凭据类命中做脱敏，避免把完整密钥写进报告与日志。"""
    start, end = span
    matched = text[start:end]
    if len(matched) <= 8:
        keep = matched[:2]
    else:
        keep = matched[:6]
    return text[:start] + keep + "***[已脱敏 %d 字符]" % (len(matched) - len(keep)) + text[end:]


def in_changed_range(line_no, ranges):
    """行号是否落在本次改动范围内；无改动信息时返回 None 表示不适用。"""
    if not ranges:
        return None
    return any(start <= line_no <= end for start, end in ranges)


def scan_file(abs_path, rel_path, language, changed_lines, rules_cache, rules):
    """逐行套用规则，返回该文件的候选点列表。"""
    if language not in rules_cache:
        rules_cache[language] = rules_for_language(rules, language)
    applicable = rules_cache[language]
    if not applicable:
        return []

    try:
        with open(abs_path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return []

    found = []
    for idx, raw in enumerate(lines, start=1):
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        for rule in applicable:
            match = rule["_re"].search(line)
            if not match:
                continue
            if rule["_exclude_re"] and rule["_exclude_re"].search(line):
                continue
            snippet = line.strip()
            if rule["kind"] == "secret":
                offset = len(line) - len(line.lstrip())
                snippet = mask_secret(
                    snippet, (max(match.start() - offset, 0), max(match.end() - offset, 0)))
            if len(snippet) > SNIPPET_MAX:
                snippet = snippet[:SNIPPET_MAX] + " …"
            found.append({
                "file": rel_path,
                "line": idx,
                "kind": rule["kind"],
                "rule_id": rule["id"],
                "fingerprint": fingerprint_for(rule["id"], rel_path, idx),
                "category": rule.get("category", ""),
                "cwe": rule.get("cwe", ""),
                "severity_hint": rule.get("severity_hint", "info"),
                "in_change": in_changed_range(idx, changed_lines),
                "snippet": snippet,
                "note": rule.get("note", ""),
            })
    return found


def targets_from_scope(scope_path):
    """从 scope.json 读出文件清单。"""
    with open(scope_path, "r", encoding="utf-8") as fh:
        scope = json.load(fh)
    return scope_targets(scope)


def scope_targets(scope):
    repo = scope.get("repo", ".")
    targets = [
        (entry["path"], entry.get("language", "other"), entry.get("changed_lines", []))
        for entry in scope.get("files", [])
    ]
    return repo, targets


def targets_from_paths(repo, paths):
    """从 --path 参数直接构造文件清单。"""
    targets = []
    for path in paths:
        abs_path = path if os.path.isabs(path) else os.path.join(repo, path)
        if not os.path.isfile(abs_path):
            continue
        rel = os.path.relpath(abs_path, repo).replace("\\", "/")
        targets.append((rel, detect_language(rel), []))
    return targets


def prefilter_targets(repo, targets, rules_file=DEFAULT_RULES, l1_only=False,
                      max_candidates=DEFAULT_MAX_CANDIDATES):
    project_cfg, config_error = load_project_config(repo)
    ignored = [target for target in targets if not ignored_by_config(target[0], project_cfg["ignore_paths"])]
    ignored_count = len(targets) - len(ignored)
    targets = ignored

    custom_rule_paths = []
    for item in project_cfg["rules"]:
        custom_rule_paths.append(item if os.path.isabs(item) else os.path.join(repo, item))
    if rules_file != DEFAULT_RULES:
        custom_rule_paths.insert(0, rules_file)
    rule_paths = [DEFAULT_RULES] + [path for path in custom_rule_paths if os.path.isfile(path)]
    rules, broken = load_rule_sets(rule_paths, l1_only)
    rules_cache = {}
    candidates = []
    suppressed = []
    scanned = 0
    truncated = False

    for rel_path, language, changed_lines in targets:
        abs_path = os.path.join(repo, rel_path)
        scanned += 1
        file_hits = scan_file(abs_path, rel_path, language, changed_lines, rules_cache, rules)
        for item in file_hits:
            allow = allow_hit(item, project_cfg["allow"])
            if allow:
                suppressed.append({
                    "file": item["file"],
                    "line": item["line"],
                    "rule_id": item["rule_id"],
                    "fingerprint": item["fingerprint"],
                    "reason": allow.get("reason", ""),
                })
            else:
                candidates.append(item)
        if len(candidates) >= max_candidates:
            truncated = True
            candidates = candidates[:max_candidates]
            break

    # 优先看落在改动行内的、以及严重级别提示更高的候选点
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    candidates.sort(key=lambda c: (
        0 if c["in_change"] else 1,
        severity_order.get(c["severity_hint"], 9),
        c["file"], c["line"],
    ))

    by_kind, by_category = {}, {}
    for item in candidates:
        by_kind[item["kind"]] = by_kind.get(item["kind"], 0) + 1
        if item["category"]:
            by_category[item["category"]] = by_category.get(item["category"], 0) + 1

    return {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "repo": repo.replace("\\", "/"),
        "rules_loaded": len(rules),
        "scanned_files": scanned,
        "total_candidates": len(candidates),
        "truncated": truncated,
        "in_change_note": "in_change 为 null 表示该文件按整份扫描，没有增量行的概念",
        "by_kind": dict(sorted(by_kind.items(), key=lambda kv: -kv[1])),
        "by_category": dict(sorted(by_category.items(), key=lambda kv: -kv[1])),
        "broken_rules": broken,
        "config_error": config_error,
        "ignored_files": ignored_count,
        "suppressed": {"count": len(suppressed), "items": suppressed[:200]},
        "candidates": candidates,
    }


def main():
    parser = argparse.ArgumentParser(description="security-scan 规则预筛")
    parser.add_argument("--scope", help="collect_scope.py 产出的 scope.json")
    parser.add_argument("--path", action="append", default=[], help="直接指定文件，可重复")
    parser.add_argument("--repo", default=".", help="仓库根目录，--path 模式下用于计算相对路径")
    parser.add_argument("--rules", default=DEFAULT_RULES, help="规则文件路径")
    parser.add_argument("--l1-only", action="store_true", help="只用 L1 快检规则集")
    parser.add_argument("--max-candidates", type=int, default=DEFAULT_MAX_CANDIDATES)
    parser.add_argument("--out", help="输出 JSON 路径；不给则打印到标准输出")
    args = parser.parse_args()

    if not args.scope and not args.path:
        parser.error("需要 --scope 或至少一个 --path")

    if args.scope:
        repo, targets = targets_from_scope(args.scope)
    else:
        repo = os.path.abspath(args.repo)
        targets = targets_from_paths(repo, args.path)

    result = prefilter_targets(repo, targets, args.rules, args.l1_only, args.max_candidates)
    scanned = result["scanned_files"]
    candidates = result["candidates"]
    truncated = result["truncated"]
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print("候选点已写入 %s：扫描 %d 个文件，命中 %d 处%s" % (
            args.out, scanned, len(candidates), "（已截断）" if truncated else ""))
        if result["by_category"]:
            print("  按类别：" + "、".join(
                "%s(%d)" % (k, v) for k, v in result["by_category"].items()))
        print("  提醒：候选点是待查线索，不是漏洞判定。")
    else:
        print(text)

    return 0


if __name__ == "__main__":
    sys.exit(main())
