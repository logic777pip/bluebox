#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""firewall/cli.py — 防火墙联动命令行。

    python -m firewall.cli backends [--json]
    python -m firewall.cli status [--json]
    python -m firewall.cli block <ip> [--ttl 3600] [--port 0] [--proto any]
                                  [--direction outbound] [--reason ...] [--score 0] [--force]
    python -m firewall.cli unblock <ip|handle>
    python -m firewall.cli expire
    python -m firewall.cli selftest [--json] [--out f]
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

from firewall.base import available_backends, make_backend  # noqa: E402
from firewall.manager import BlockManager, load_config  # noqa: E402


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


def cmd_backends(args: argparse.Namespace) -> int:
    cfg = load_config()
    subs = (cfg.get("backends") or {})
    rows: List[dict] = []
    for name in available_backends():
        try:
            b = make_backend(name, subs.get(name) or {})
            ok, why = b.health()
            rows.append({"name": name, "healthy": ok, "health_detail": why,
                         "real_effects": getattr(b, "real_effects", True)})
        except Exception as exc:  # noqa: BLE001
            rows.append({"name": name, "healthy": False, "health_detail": str(exc)})
    if args.json:
        _emit(json.dumps(rows, ensure_ascii=False, indent=2), args.out)
    else:
        for r in rows:
            print(f"[{'OK ' if r['healthy'] else 'NO '}] {r['name']:<10} "
                  f"{'真实' if r.get('real_effects') else '仅计划'}  {r.get('health_detail')}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    m = BlockManager(load_config())
    st = m.status()
    if args.json:
        _emit(json.dumps(st, ensure_ascii=False, indent=2), args.out)
        return 0
    print(f"backend={st['backend']['name']} healthy={st['healthy']} {st['health_detail']}")
    print(f"auto_block={st['auto_block']} min_score={st['min_score']} "
          f"ttl={st['default_ttl']}s(max {st['max_ttl']}s) active={st['active']}")
    for r in st["rules"]:
        print(f"  - {r['key']} handle={r['handle']} 剩余{r['expires_in']}s score={r['score']}")
    return 0


def cmd_block(args: argparse.Namespace) -> int:
    m = BlockManager(load_config())
    res = m.block(args.ip, domain=args.domain, reason=args.reason,
                  ttl_seconds=args.ttl, score=args.score, source="cli",
                  direction=args.direction, port=args.port, proto=args.proto,
                  force=args.force)
    print(json.dumps(res.to_dict(), ensure_ascii=False))
    return 0 if res.ok else 1


def cmd_unblock(args: argparse.Namespace) -> int:
    m = BlockManager(load_config())
    res = m.unblock(args.target)
    print(json.dumps(res.to_dict(), ensure_ascii=False))
    return 0 if res.ok else 1


def cmd_expire(args: argparse.Namespace) -> int:
    m = BlockManager(load_config())
    if getattr(args, "loop", False):
        import time as _t  # noqa: PLC0415
        interval = max(5.0, float(getattr(args, "interval", 60.0) or 60.0))
        print(f"TTL 清理常驻运行：每 {interval:.0f}s 检查一次（Ctrl+C 停止）", flush=True)
        try:
            while True:
                gone = m.expire_due()
                if gone:
                    print(json.dumps({"expired": gone, "count": len(gone)},
                                     ensure_ascii=False), flush=True)
                _t.sleep(interval)
        except KeyboardInterrupt:
            print("已停止", flush=True)
        return 0
    gone = m.expire_due()
    print(json.dumps({"expired": gone, "count": len(gone)}, ensure_ascii=False))
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    from firewall.selftest import run_selftest  # noqa: PLC0415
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
    ap = argparse.ArgumentParser(prog="python -m firewall.cli", description="接口式防火墙联动")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("backends")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_backends)

    p = sub.add_parser("status")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("block")
    p.add_argument("ip")
    p.add_argument("--domain", default="")
    p.add_argument("--ttl", type=int, default=None)
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--proto", default="any")
    p.add_argument("--direction", default="outbound")
    p.add_argument("--reason", default="manual")
    p.add_argument("--score", type=int, default=0)
    p.add_argument("--force", action="store_true", help="忽略自动封禁门槛")
    p.set_defaults(func=cmd_block)

    p = sub.add_parser("unblock")
    p.add_argument("target")
    p.set_defaults(func=cmd_unblock)

    p = sub.add_parser("expire")
    p.add_argument("--loop", action="store_true", help="常驻：定时清理到期的封禁（后台组件 fw_expire 用）")
    p.add_argument("--interval", type=float, default=60.0)
    p.set_defaults(func=cmd_expire)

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
