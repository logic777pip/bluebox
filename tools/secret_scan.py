#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/secret_scan.py — 提交前敏感信息扫描（只看 git 跟踪的文件）。

用法：
    python tools/secret_scan.py            # 扫 git ls-files 里的文本文件
    python tools/secret_scan.py --staged   # 只扫已暂存（git diff --cached --name-only）

只报「像凭据」的东西（真密钥/口令/私钥），文档里的示例占位符（<...>、xxx、
从环境变量读的键名）不算。返回码 0 = 未发现，1 = 有命中。
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parents[1]

# 明显是真凭据的形状
PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("github_token", re.compile(r"\b(ghp|gho|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{10,}\b")),
]

# 键名像凭据、值看起来是实值的（排除占位符/环境变量引用）
KV = re.compile(
    r"""(?i)\b(api[_-]?key|secret|token|passwd|password)\b\s*[:=]\s*["']?([^\s"',}#]{8,})""")

PLACEHOLDER = re.compile(
    r"""(?i)^(<|>|\$|%|\{|\[|your|example|changeme|none|null|true|false|""$|xxx|env)""")


def _list_files(staged: bool) -> List[str]:
    cmd = ["git", "diff", "--cached", "--name-only"] if staged else ["git", "ls-files"]
    out = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                         encoding="utf-8", errors="replace")
    return [x.strip() for x in out.stdout.splitlines() if x.strip()]


def scan() -> List[Tuple[str, int, str]]:
    hits: List[Tuple[str, int, str]] = []
    for rel in _list_files("--staged" in sys.argv):
        p = ROOT / rel
        if not p.is_file():
            continue
        if p.suffix.lower() in (".png", ".ico", ".npy", ".jsonl") or p.stat().st_size > 3_000_000:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            for name, rx in PATTERNS:
                if rx.search(line):
                    hits.append((rel, i, f"{name}: {line.strip()[:120]}"))
            m = KV.search(line)
            if m:
                val = m.group(2)
                if not PLACEHOLDER.match(val) and "os.environ" not in line \
                        and "getenv" not in line:
                    hits.append((rel, i, f"疑似硬编码凭据: {line.strip()[:120]}"))
    return hits


def main() -> int:
    hits = scan()
    if not hits:
        print("未发现疑似凭据")
        return 0
    for rel, ln, detail in hits:
        print(f"{rel}:{ln}: {detail}")
    print(f"\n共 {len(hits)} 处，请人工确认后再提交")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
