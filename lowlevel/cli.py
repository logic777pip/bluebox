#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lowlevel/cli.py — 系统-1 层检测命令行（BadUSB / DMA / 固件）。

    python -m lowlevel.cli scan [--json] [--out file]
    python -m lowlevel.cli selftest [--json] [--out file]
    python -m lowlevel.cli reset-baseline
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from lowlevel.scanner import LowLevelConfig, LowLevelScanner  # noqa: E402


def _emit(text: str, out: Optional[str]) -> None:
    if out:
        p = Path(out)
        if not p.is_absolute():
            p = PROJECT_ROOT / p
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        print(f"已写入 {p}")
    else:
        print(text)


def cmd_scan(args: argparse.Namespace) -> int:
    cfg = LowLevelConfig.load()
    res = LowLevelScanner(cfg).scan()
    if args.json:
        _emit(json.dumps(res, ensure_ascii=False, indent=2), args.out)
        return 0
    lines = [f"系统-1 层扫描：发现 {res['count']} 项"
             + ("（首次运行：仅建基线）" if res.get("first_run") else "")]
    os_info_d = res.get("os") or {}
    if os_info_d.get("friendly_name"):
        lines.append(f"主机：{os_info_d.get('friendly_name')}  "
                     f"family={os_info_d.get('family')} supported={os_info_d.get('supported')}")
    p = res.get("posture") or {}
    lines.append(f"姿势：SecureBoot={p.get('secure_boot')} DMA保护={p.get('dma_protection')} "
                 f"HVCI={p.get('hvci')} USB设备={p.get('usb_devices')} "
                 f"PCI设备={p.get('pci_devices')}")
    for f in res.get("findings") or []:
        lines.append(f"- [{f['severity']}] {f['kind']}/{f['rule']}: {f['detail']}")
    _emit("\n".join(lines), args.out)
    return 0 if all(f.get("severity") not in ("HIGH", "CRITICAL")
                    for f in res.get("findings") or []) else 2


def cmd_selftest(args: argparse.Namespace) -> int:
    from lowlevel.selftest import run_selftest  # noqa: PLC0415
    res = run_selftest()
    if args.json:
        _emit(json.dumps(res, ensure_ascii=False, indent=2), args.out)
    else:
        lines = []
        for c in res["checks"]:
            lines.append(f"[{'PASS' if c['ok'] else 'FAIL'}] {c['name']}")
            if c["detail"]:
                lines.append(f"        {c['detail']}")
        lines.append(f"\n通过 {res['passed']} / 失败 {res['failed']} / 共 {res['total']}")
        _emit("\n".join(lines), args.out)
    return 0 if res["failed"] == 0 else 1


def cmd_reset(args: argparse.Namespace) -> int:
    cfg = LowLevelConfig.load()
    sc = LowLevelScanner(cfg)
    if sc.state_path.exists():
        sc.state_path.unlink()
        print(f"已删除基线 {sc.state_path}（下次 scan 会重建）")
    else:
        print("基线文件不存在")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m lowlevel.cli", description="系统-1 层检测")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scan")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("selftest")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_selftest)

    p = sub.add_parser("reset-baseline")
    p.set_defaults(func=cmd_reset)
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
