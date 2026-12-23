#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ids/cli.py — 通用 IDS 命令行。

    python -m ids.cli backends [--json]                 # 抓包后端可用性
    python -m ids.cli analyze <pcap> [--json] [--out f] # 离线分析 pcap
    python -m ids.cli sniff [--kind auto|raw|tshark] [--seconds 60]
                            [--out detections.jsonl] [--intel ioc.json] [--json]
    python -m ids.cli selftest [--json] [--out f]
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

from ids.capture import probe_sources  # noqa: E402
from ids.engine import IdsEngine, IocMemory, load_config, run_capture  # noqa: E402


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
    res = probe_sources()
    if args.json:
        _emit(json.dumps(res, ensure_ascii=False, indent=2), args.out)
    else:
        for item in res:
            print(f"[{'OK ' if item['ok'] else 'NO '}] {item['kind']:<8} {item['detail']}")
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    eng = IdsEngine(cfg=load_config())
    if args.intel:
        eng.intel = IocMemory()
        eng.intel.load_json(args.intel)
    dets = eng.analyze_pcap(args.pcap)
    payload = {"pcap": args.pcap, "packets": eng.stats.packets,
               "flows": len(eng.table), "count": len(dets),
               "detections": [d.to_dict() for d in dets]}
    if args.json:
        _emit(json.dumps(payload, ensure_ascii=False, indent=2), args.out)
    else:
        print(f"pcap={args.pcap} 包={eng.stats.packets} flow={len(eng.table)} 检出={len(dets)}")
        for d in dets:
            print(f"  [{d.severity:<6}] score={d.score:<3} {d.rule}: {d.detail}")
        if args.out:
            _emit(json.dumps(payload, ensure_ascii=False, indent=2), args.out)
    return 0 if not dets else 2


def cmd_sniff(args: argparse.Namespace) -> int:
    secs = float(args.seconds)
    duration = None if secs <= 0 else secs          # 0（或负）= 无限，供后台常驻用
    if duration is None:
        print("IDS 持续运行（Ctrl+C 停止）；按住后台请用 tools\\daemon.py start", flush=True)
    try:
        res = run_capture(args.kind, seconds=duration, out_path=args.out,
                          intel_file=args.intel, cfg=load_config(),
                          auto_block=bool(getattr(args, "block", False)))
    except KeyboardInterrupt:
        print("已停止", flush=True)
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"抓包失败：{exc}", file=sys.stderr)
        return 1
    if args.json:
        _emit(json.dumps(res, ensure_ascii=False, indent=2), args.out_json)
    else:
        print(f"源={res['source']} 包={res['packets']} flow={res['flows']} 检出={res['count']}")
        for d in res["detections"]:
            print(f"  [{d['severity']:<6}] score={d['score']:<3} {d['rule']}: {d['detail']}")
        if res.get("blocker") and (res.get("blocked") or []):
            print(f"自动封禁（后端 {res['blocker']}）：")
            for b in res.get("blocked") or []:
                print(f"  [{'OK' if b['ok'] else '--'}] {b['rule']}: {b['detail']}")
        if res.get("source") == "null":
            # 放最后一行：daemon status 用它当“退出原因”
            print("[!] 没有可用抓包源：raw socket 需要管理员，tshark 需另装；本次 0 包",
                  flush=True)
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    from ids.selftest import run_selftest  # noqa: PLC0415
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
    ap = argparse.ArgumentParser(prog="python -m ids.cli", description="通用网络入侵检测（packet/flow）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("backends")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_backends)

    p = sub.add_parser("analyze", help="离线分析 pcap")
    p.add_argument("pcap")
    p.add_argument("--intel", default=None, help="IOC json（{ips:[],domains:[]}）")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("sniff", help="实时抓包 + 检测")
    p.add_argument("--kind", default="auto", choices=["auto", "raw", "tshark", "null"])
    p.add_argument("--seconds", type=float, default=60.0,
                   help="抓包秒数；0 = 无限（后台常驻用）")
    p.add_argument("--out", default=None, help="检出写入的 jsonl")
    p.add_argument("--intel", default=None)
    p.add_argument("--block", action="store_true",
                   help="高置信检出交给 firewall.BlockManager 自动封禁（默认关）")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out-json", default=None)
    p.set_defaults(func=cmd_sniff)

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
