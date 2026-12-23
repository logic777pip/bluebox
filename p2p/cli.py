#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""p2p/cli.py — 无中心 P2P 联动命令行。

    python -m p2p.cli selftest [--json] [--out f]
    python -m p2p.cli node --id node-a --port 8200 --peers peers.json [--state logs/p2p/a.json]

peers.json 是数组：[{"node_id": "node-b", "url": "http://10.0.0.2:8200", "secret": "..."}]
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

from p2p.node import Peer, PeerNode  # noqa: E402
from p2p.store import GossipStore  # noqa: E402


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


def cmd_selftest(args: argparse.Namespace) -> int:
    from p2p.selftest import run_selftest  # noqa: PLC0415
    res = run_selftest()
    if args.json:
        _emit(json.dumps(res, ensure_ascii=False, indent=2), args.out)
    else:
        lines = []
        for c in res["checks"]:
            lines.append(f"[{'PASS' if c['ok'] else 'FAIL'}] {c['name']}")
            if c["detail"] and not c["ok"]:
                lines.append(f"        {c['detail']}")
        lines.append(f"\n通过 {res['passed']} / 失败 {res['failed']} / 共 {res['total']}")
        _emit("\n".join(lines), args.out)
    return 0 if res["failed"] == 0 else 1


def _load_peers(path: Optional[str]) -> List[Peer]:
    if not path:
        return []
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    out: List[Peer] = []
    for it in raw:
        out.append(Peer(node_id=str(it["node_id"]), url=str(it["url"]),
                        secret=str(it.get("secret") or "")))
    return out


def cmd_node(args: argparse.Namespace) -> int:
    peers = _load_peers(args.peers)
    store = GossipStore(args.state) if args.state else GossipStore()
    node = PeerNode(args.id, secret=args.secret or None, peers=peers, store=store,
                    host=args.host, port=int(args.port),
                    gossip_interval=float(args.interval))
    port = node.start_server()
    print(f"p2p node '{node.node_id}' listening on http://{args.host}:{port}  "
          f"peers={[p.node_id for p in peers]}  records={len(node.store)}")
    try:
        node.run_forever()
    except KeyboardInterrupt:
        pass
    finally:
        node.stop()
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m p2p.cli", description="无中心 P2P 联动")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("selftest")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_selftest)

    p = sub.add_parser("node")
    p.add_argument("--id", required=True)
    p.add_argument("--secret", default="")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8200)
    p.add_argument("--peers", default=None)
    p.add_argument("--state", default=None)
    p.add_argument("--interval", type=float, default=15.0)
    p.set_defaults(func=cmd_node)
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
