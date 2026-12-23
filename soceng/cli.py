#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""soceng/cli.py — 社工攻击防御命令行。

    python -m soceng.cli attach <path> [--json]
    python -m soceng.cli lnk <path> [--json]
    python -m soceng.cli url <url> [--ioc-domain ...] [--json]
    python -m soceng.cli usb <root> [--json]
    python -m soceng.cli selftest [--json] [--out f]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from soceng.attachments import analyze_attachment  # noqa: E402
from soceng.lnk import analyze_lnk  # noqa: E402
from soceng.urls import analyze_url  # noqa: E402
from soceng.usb import analyze_usb  # noqa: E402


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


def _show(res: dict, as_json: bool, key: str = "name") -> None:
    if as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return
    print(f"{key}={res.get(key) or res.get('path') or res.get('url') or res.get('root')} "
          f"score={res.get('score')} severity={res.get('severity')} verdict={res.get('verdict')}")
    for f in res.get("findings") or []:
        print(f"  - [{f.get('severity')}] +{f.get('score')} {f.get('rule')}: {f.get('detail')}")


def cmd_attach(args: argparse.Namespace) -> int:
    res = analyze_attachment(args.path)
    _show(res, args.json)
    return 0 if res.get("score", 0) < 30 else 2


def cmd_lnk(args: argparse.Namespace) -> int:
    res = analyze_lnk(args.path)
    _show(res, args.json)
    return 0 if res.get("score", 0) < 30 else 2


def cmd_url(args: argparse.Namespace) -> int:
    res = analyze_url(args.url, ioc_domains=args.ioc_domain or [])
    _show(res, args.json, key="url")
    return 0 if res.get("score", 0) < 30 else 2


def cmd_usb(args: argparse.Namespace) -> int:
    res = analyze_usb(args.root)
    _show(res, args.json, key="root")
    return 0 if res.get("score", 0) < 30 else 2


def cmd_selftest(args: argparse.Namespace) -> int:
    from soceng.selftest import run_selftest  # noqa: PLC0415
    res = run_selftest()
    if args.json:
        _emit(json.dumps(res, ensure_ascii=False, indent=2), args.out)
    else:
        lines: List[str] = []
        for c in res["checks"]:
            lines.append(f"[{'PASS' if c['ok'] else 'FAIL'}] {c['name']}")
            if c["detail"] and not c["ok"]:
                lines.append(f"        {c['detail']}")
        lines.append(f"\n通过 {res['passed']} / 失败 {res['failed']} / 共 {res['total']}")
        _emit("\n".join(lines), args.out)
    return 0 if res["failed"] == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m soceng.cli", description="社工攻击防御")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("attach")
    p.add_argument("path")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_attach)

    p = sub.add_parser("lnk")
    p.add_argument("path")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_lnk)

    p = sub.add_parser("url")
    p.add_argument("url")
    p.add_argument("--ioc-domain", action="append", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_url)

    p = sub.add_parser("usb")
    p.add_argument("root")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_usb)

    p = sub.add_parser("selftest")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_selftest)
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
