#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/fix_doc_links.py — 一次性修正 docs/DEVELOPMENT_REPORT.md 迁移后的相对链接。

README.md 移入 docs/ 后，文中的 `](docs/XXX.md)` 需变成 `](XXX.md)`；
顺带在开头补一行说明（本文件是开发报告，精简 README 见仓库根）。
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "docs" / "DEVELOPMENT_REPORT.md"

HEADER = (
    "> **本文是完整的开发报告**（开发过程、实验记录、失败与修正、评测数据）。\n"
    "> 想要一页看懂系统能做什么、优势在哪、怎么跑起来 → 见仓库根目录 [`README.md`](../README.md)。\n\n"
)


def main() -> int:
    text = TARGET.read_text(encoding="utf-8")
    n = len(re.findall(r"\]\(docs/", text))
    text = text.replace("](docs/", "](")

    # 首行标题之后插入说明（幂等）
    if "本文是完整的开发报告" not in text:
        lines = text.splitlines(keepends=True)
        text = lines[0] + "\n" + HEADER + "".join(lines[1:])

    TARGET.write_text(text, encoding="utf-8")
    print(f"替换 docs/ 链接 {n} 处；文件行数 {text.count(chr(10)) + 1}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
