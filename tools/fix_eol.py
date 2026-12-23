#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/fix_eol.py — 把指定文件的行尾改成 CRLF 或 LF（Windows 脚本用）。

    python tools/fix_eol.py --crlf start.bat *.ps1
    python tools/fix_eol.py --lf   raspi-ids/**/*.sh

为什么需要：编辑器/工具新建文件默认 LF，而 cmd 的 .bat 在 LF 下行尾解析不可靠
（`goto` 标签可能失灵）；`*.ps1` 同理由 .gitattributes 规定 CRLF。
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parents[1]


def convert(path: Path, eol: str) -> bool:
    data = path.read_bytes()
    norm = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    out = norm.replace(b"\n", b"\r\n") if eol == "crlf" else norm
    if out == data:
        return False
    path.write_bytes(out)
    return True


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--crlf", action="store_true")
    g.add_argument("--lf", action="store_true")
    ap.add_argument("patterns", nargs="+")
    args = ap.parse_args(argv)
    eol = "crlf" if args.crlf else "lf"
    n = 0
    for pat in args.patterns:
        for p in sorted(ROOT.glob(pat)):
            if p.is_file() and convert(p, eol):
                n += 1
                print(f"{p.relative_to(ROOT)} -> {eol.upper()}")
    print(f"共修改 {n} 个文件")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
