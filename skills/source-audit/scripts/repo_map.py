#!/usr/bin/env python3
"""repo_map —— 源码测绘（不审计，只建图）。

用法：
    python3 repo_map.py <源码根> [--focus 关键字] [--max-files 4000] [--json]

输出（默认人类可读，--json 给机器）：
    · 规模与语言分布
    · 目录结构（前两层）
    · 入口清单（HTTP 路由 / main / 中间件）
    · 危险面索引（命令执行 / 反序列化 / SQL 拼接 / 文件读写）
    · 依赖清单（go.mod / package.json / requirements.txt / pom.xml / Gemfile / composer.json）
    · 关注点命中（--focus）

设计口径：只读、不执行、不联网。给 agent 一张可导航的图，它再决定深入哪条。
"""
import json
import os
import re
import sys
from collections import Counter, defaultdict

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "target", ".venv",
             "venv", "__pycache__", ".idea", ".vscode", "out", ".next"}
TEXT_EXT = {".go", ".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".php", ".rb", ".rs",
            ".c", ".cc", ".cpp", ".h", ".cs", ".kt", ".swift", ".scala", ".sh", ".sql",
            ".yml", ".yaml", ".json", ".xml", ".properties", ".env", ".toml", ".ini"}

ENTRY_PATTERNS = [
    (r'HandleFunc\(\s*"([^"]+)"', "go-http"),
    (r'(?:router|r|app|e)\.(GET|POST|PUT|DELETE|PATCH|Any)\(\s*"([^"]+)"', "router"),
    (r'@(Get|Post|Put|Delete|Patch)Mapping\(\s*(?:value\s*=\s*)?"([^"]*)"', "spring"),
    (r'(?:Route|route)\s*:\s*\[?\s*(?:method\s*=>\s*)?[\'"]([A-Z]+)[\'"],\s*path\s*=>\s*[\'"]([^\'"]+)', "laravel"),
    (r'@(?:app|bp)\.(?:route|get|post|put|delete)\(\s*[\'"]([^\'"]+)', "flask"),
]

DANGER_PATTERNS = [
    (r'\b(?:os\.system|subprocess\.(?:call|run|Popen)|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|child_process\.exec|exec\.Command|exec\.CommandContext)\b', "命令执行"),
    (r'\b(?:pickle\.loads|yaml\.load\s*\(|unserialize\s*\(|ObjectInputStream|readObject\s*\()', "反序列化"),
    (r'(?:SELECT|INSERT|UPDATE|DELETE)[^;\n]{0,120}?(?:\+|\$\{|\' *\+ *|%s"\s*%)', "SQL 拼接嫌疑"),
    (r'\b(?:eval\s*\(|Function\s*\(|assert\s*\()', "动态求值"),
    (r'\b(?:file_get_contents|FileInputStream|readFileSync|open\s*\(\s*os\.path\.join)', "文件读写"),
    (r'(?:verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|--insecure)', "关闭证书校验"),
]

DEPS = ["go.mod", "package.json", "requirements.txt", "pom.xml", "build.gradle",
        "Gemfile", "composer.json", "Cargo.toml", "pyproject.toml"]


def walk(root, max_files):
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            if os.path.islink(p):
                continue
            files.append(p)
            if len(files) >= max_files:
                return files
    return files


def rel(root, p):
    return os.path.relpath(p, root).replace(os.sep, "/")


def read_text(p, limit=2_000_000):
    try:
        if os.path.getsize(p) > limit:
            return ""
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return ""


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = {a for a in sys.argv[1:] if a.startswith("--")}
    if not args:
        print(__doc__)
        return 2
    root = os.path.abspath(args[0])
    if not os.path.isdir(root):
        print(f"不是目录：{root}", file=sys.stderr)
        return 2
    focus = ""
    for i, a in enumerate(sys.argv):
        if a == "--focus" and i + 1 < len(sys.argv):
            focus = sys.argv[i + 1]
    max_files = 4000
    for i, a in enumerate(sys.argv):
        if a == "--max-files" and i + 1 < len(sys.argv):
            try:
                max_files = int(sys.argv[i + 1])
            except ValueError:
                pass

    files = walk(root, max_files)
    ext_counter = Counter(os.path.splitext(f)[1].lower() for f in files)
    dirs = Counter()
    for f in files:
        r = rel(root, f)
        parts = r.split("/")[:-1]
        if parts:
            dirs["/".join(parts[:2])] += 1

    entries, dangers, focus_hits = [], [], []
    focus_re = re.compile(re.escape(focus), re.I) if focus else None
    scanned = 0
    for f in files:
        ext = os.path.splitext(f)[1].lower()
        if ext not in TEXT_EXT:
            continue
        text = read_text(f)
        if not text:
            continue
        scanned += 1
        r = rel(root, f)
        for pat, kind in ENTRY_PATTERNS:
            for m in re.finditer(pat, text):
                g = [x for x in m.groups() if x]
                entries.append({"file": r, "kind": kind, "hit": " ".join(g)[:120]})
                if len(entries) >= 400:
                    break
        for pat, kind in DANGER_PATTERNS:
            for m in re.finditer(pat, text):
                line = text.count("\n", 0, m.start()) + 1
                snippet = text[max(0, m.start() - 40):m.end() + 40].replace("\n", " ")[:140]
                dangers.append({"file": r, "line": line, "kind": kind, "snippet": snippet})
                if len(dangers) >= 400:
                    break
        if focus_re:
            for m in focus_re.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                focus_hits.append({"file": r, "line": line,
                                   "snippet": text[max(0, m.start() - 60):m.end() + 60].replace("\n", " ")[:160]})
                if len(focus_hits) >= 200:
                    break

    deps = {}
    for d in DEPS:
        p = os.path.join(root, d)
        if os.path.isfile(p):
            deps[d] = read_text(p, 200_000)[:4000]

    out = {
        "root": root,
        "files_total": len(files),
        "files_scanned": scanned,
        "truncated": len(files) >= max_files,
        "languages": [{"ext": k or "(无扩展名)", "n": v} for k, v in ext_counter.most_common(15)],
        "dirs": [{"path": k, "files": v} for k, v in dirs.most_common(30)],
        "entries": entries[:80],
        "dangerous": dangers[:80],
        "deps": list(deps.keys()),
        "focus": focus,
        "focus_hits": focus_hits[:60],
    }

    if "--json" in flags:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    print(f"# 源码测绘：{root}")
    print(f"\n文件 {len(files)}（扫描 {scanned}，{'已截断' if out['truncated'] else '完整'}）")
    print("\n## 语言分布")
    for l in out["languages"]:
        print(f"  {l['ext']:<12} {l['n']}")
    print("\n## 顶层目录（文件数）")
    for d in out["dirs"][:15]:
        print(f"  {d['path']:<50} {d['files']}")
    print(f"\n## 入口（前 {len(out['entries'])} 条）")
    for e in out["entries"][:40]:
        print(f"  [{e['kind']}] {e['file']}: {e['hit']}")
    print(f"\n## 危险面索引（前 {len(out['dangerous'])} 条，仅嫌疑不下结论）")
    for d in out["dangerous"][:40]:
        print(f"  {d['kind']:<10} {d['file']}:{d['line']}  {d['snippet'][:100]}")
    if deps:
        print(f"\n## 依赖清单：{', '.join(deps.keys())}")
        for k, v in deps.items():
            print(f"  --- {k} 前 15 行 ---")
            for line in v.splitlines()[:15]:
                print("   ", line)
    if focus:
        print(f"\n## 关注点「{focus}」命中 {len(out['focus_hits'])} 处")
        for h in out["focus_hits"][:25]:
            print(f"  {h['file']}:{h['line']}  {h['snippet'][:110]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
