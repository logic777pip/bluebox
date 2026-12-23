#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/diff_remote.py — 比较本地 HEAD 与某个远端 ref 的树（只看文件级差异）。

    python tools/diff_remote.py origin/main
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _git(*args: str) -> str:
    out = subprocess.run(["git", *args], cwd=str(ROOT), capture_output=True, text=True,
                         encoding="utf-8", errors="replace")
    return out.stdout


def blobs(ref: str) -> dict:
    d = {}
    for line in _git("ls-tree", "-r", ref).splitlines():
        meta, _, path = line.partition("\t")
        parts = meta.split()
        if len(parts) == 3 and parts[1] == "blob":
            d[path] = parts[2]
    return d


def main() -> int:
    ref = sys.argv[1] if len(sys.argv) > 1 else "origin/main"
    r = blobs(ref)
    l = blobs("HEAD")
    ronly = sorted(set(r) - set(l))
    lonly = sorted(set(l) - set(r))
    diff = sorted(k for k in set(r) & set(l) if r[k] != l[k])
    print(f"{ref}: {len(r)} 文件；HEAD: {len(l)} 文件")
    print(f"仅远端有 ({len(ronly)}): {ronly[:30]}")
    print(f"仅本地有 ({len(lonly)}): {lonly[:10]}{' ...' if len(lonly) > 10 else ''}")
    print(f"内容不同 ({len(diff)}): {diff[:20]}{' ...' if len(diff) > 20 else ''}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
