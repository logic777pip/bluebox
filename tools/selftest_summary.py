#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/selftest_summary.py — 汇总 logs/*_selftest.json 的通过情况。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass
    rows = []
    bad = 0
    for p in sorted((ROOT / "logs").glob("*_selftest.json")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            rows.append((p.name, "-", "-", "-", f"读取失败: {exc}"))
            bad += 1
            continue
        passed, failed, total = d.get("passed"), d.get("failed"), d.get("total")
        ok = (failed == 0)
        if not ok:
            bad += 1
        rows.append((p.stem.replace("_selftest", ""), passed, failed, total,
                     "OK" if ok else "FAIL"))
    w = max((len(str(r[0])) for r in rows), default=10)
    lines = [f"{'module'.ljust(w)}  pass  fail  total  status"]
    for r in rows:
        lines.append(f"{str(r[0]).ljust(w)}  {str(r[1]).rjust(4)}  {str(r[2]).rjust(4)}"
                     f"  {str(r[3]).rjust(5)}  {r[4]}")
    lines.append("")
    lines.append(f"合计 {len(rows)} 个模块；有失败的模块数 = {bad}")
    out = "\n".join(lines)
    print(out)
    (ROOT / "logs" / "selftest_summary.txt").write_text(out, encoding="utf-8")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
