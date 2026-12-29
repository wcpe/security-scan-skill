#!/usr/bin/env python3
"""security-scan 的按需命令行入口。所有操作只读取输入，不安装钩子。"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
import collect_scope
import l1_check
import prefilter

SKILL = Path(__file__).resolve().parent.parent


def output(data):
    print(json.dumps(data, ensure_ascii=False, indent=2))


def scan(args):
    if args.mode == "paths" and not args.path:
        raise ValueError("paths 模式至少需要一个 --path")
    if args.max_candidates < 1:
        raise ValueError("--max-candidates 必须是正数")
    if args.base and args.base.startswith("-"):
        raise ValueError("--base 必须是 Git 引用")
    mode = args.mode
    if mode == "full":
        args.mode = "repo"
    scope = collect_scope.build_scope(args)
    repo, targets = prefilter.scope_targets(scope)
    candidates = prefilter.prefilter_targets(repo, targets, max_candidates=args.max_candidates)
    output({
        "mode": mode,
        "path": repo,
        "scope": {
            "files": scope["total_files"],
            "changed_lines": scope["changed_lines_total"],
            "languages": scope["languages"],
            "notes": scope["notes"],
            "over_limit": scope["over_limit"],
        },
        "candidates": candidates,
        "next": "预筛只返回候选点。请按照 SKILL.md 核实因果链。",
    })


def rules(args):
    db = json.loads(Path(prefilter.DEFAULT_RULES).read_text(encoding="utf-8"))["rules"]
    if args.language:
        db = prefilter.rules_for_language(db, args.language.lower())
    selected = [r for r in db if (not args.kind or r["kind"] == args.kind)
                and (not args.l1_only or r.get("l1"))]
    output({"count": len(selected), "rules": selected})


def doc(args):
    allowed = {"SKILL.md": SKILL / "SKILL.md"}
    for folder in ("references", "references/lang"):
        for f in (SKILL / folder).glob("*.md"):
            if f.resolve().parent == SKILL / folder:
                allowed[f.relative_to(SKILL).as_posix()] = f
    if args.name not in allowed:
        raise ValueError("仅可读取 SKILL.md 和 references 下的参考文档")
    sys.stdout.write(allowed[args.name].read_text(encoding="utf-8"))


def l1(args):
    if not (args.file or args.stdin):
        raise ValueError("请提供 --file 或 --stdin")
    if args.file:
        if not all(Path(f).is_file() for f in args.file):
            raise ValueError("检查文件不存在")
        l1_check.run_manual(args.file)
    if args.stdin:
        text = sys.stdin.buffer.read().decode("utf-8-sig")
        hits = l1_check.scan_text(l1_check.load_l1_rules(),
                                  collect_scope.detect_language(args.filename), text,
                                  bool(l1_check.TEST_PATH_RE.search(args.filename)), args.filename)
        print("%s：命中 %d 处" % (args.filename, len(hits)))
        for hit in hits:
            print(l1_check.format_candidate(hit))


def staged_lines(diff):
    """只读取索引补丁的新增内容，保留原始目标路径和行号。"""
    name = None
    line_no = 0
    for line in diff.split("\n"):
        if line.startswith("diff --git "):
            name, line_no = None, 0
        elif line.startswith("+++ ") and not line_no:
            target = line[4:].rstrip("\t")
            if target.startswith('"'):
                target = json.loads(target)
            if target.startswith("b/"):
                name = target[2:]
        elif name and line.startswith("@@ "):
            header = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
            if header:
                line_no = int(header.group(1))
        elif name and line_no and line.startswith(("+", " ")):
            if line.startswith("+"):
                yield name, line_no, line[1:]
            line_no += 1


def staged(args):
    ok, root = collect_scope.run_git(args.repo, ["rev-parse", "--show-toplevel"])
    if not ok:
        raise ValueError("未找到 Git 仓库")
    root = root.rstrip("\r\n")
    ok, patch = collect_scope.run_git(root, [
        "diff", "--cached", "--unified=0", "--no-ext-diff", "--no-textconv", "--no-color",
        "--src-prefix=a/", "--dst-prefix=b/", "--",
    ])
    if not ok:
        raise ValueError("无法读取 Git 暂存区")
    context = l1_check.load_project_l1_context(root)
    hits = []
    for name, line_no, text in staged_lines(patch):
        if Path(name).suffix.lower() not in collect_scope.LANG_BY_EXT and Path(name).name not in (
                "Dockerfile", "Makefile", ".env"):
            continue
        hits.extend(l1_check.scan_text(context["rules"], collect_scope.detect_language(name),
                                       text, bool(l1_check.TEST_PATH_RE.search(name)), name, line_no))
    kept, ignored, error, _ = l1_check.apply_project_l1_config(hits, root, context)
    if error:
        print("配置提示：%s" % error, file=sys.stderr)
    if ignored:
        print("已豁免 %d 处命中。" % ignored, file=sys.stderr)
    if kept:
        print("暂存新增行命中 %d 处 L1 模式，请核实。" % len(kept), file=sys.stderr)
        for hit in kept[:l1_check.MAX_REPORTED]:
            print(l1_check.format_candidate(hit), file=sys.stderr)
        return 2
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    p = commands.add_parser("scan", help="收集范围并预筛")
    p.add_argument("--mode", required=True, choices=["l2", "l3", "full", "paths"])
    p.add_argument("--repo", default=".")
    p.add_argument("--path", action="append", default=[])
    p.add_argument("--base")
    p.add_argument("--max-candidates", type=int, default=500)
    p.set_defaults(run=scan, limit=collect_scope.DEFAULT_LIMIT)
    p = commands.add_parser("l1", help="快检文件或标准输入中的 UTF-8 片段")
    p.add_argument("--file", action="append")
    p.add_argument("--stdin", action="store_true")
    p.add_argument("--filename", default="snippet.java")
    p.set_defaults(run=l1)
    p = commands.add_parser("rules", help="按语言、类别和 L1 标记查询内置规则")
    p.add_argument("--language")
    p.add_argument("--kind", choices=["source", "sink", "sanitizer", "secret", "config"])
    p.add_argument("--l1-only", action="store_true")
    p.set_defaults(run=rules)
    p = commands.add_parser("doc", help="读取技能或语言参考")
    p.add_argument("name")
    p.set_defaults(run=doc)
    p = commands.add_parser("staged", help="仅检查暂存区新增行，命中返回 2")
    p.add_argument("--repo", default=".")
    p.set_defaults(run=staged)
    args = parser.parse_args()
    try:
        return args.run(args)
    except (OSError, ValueError) as exc:
        print("检查失败：%s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
