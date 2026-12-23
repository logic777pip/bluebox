#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""memscan/cli.py — 内存扫描命令行。

    python -m memscan.cli scan [--pid PID ...] [--json] [--out file]
    python -m memscan.cli tools [--json]
    python -m memscan.cli capture [--real] [--out file] [--json]
    python -m memscan.cli schedule [--once]
    python -m memscan.cli selftest [--json] [--out file]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from memscan.external import capture_full_memory, detect_memory_tools  # noqa: E402
from memscan.runner import load_memscan_config, make_run_once, run_memscan  # noqa: E402
from memscan.scheduler import MemoryScanScheduler, ScheduleConfig  # noqa: E402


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
    cfg = load_memscan_config()
    res = run_memscan(cfg, pids=args.pid or None)
    if args.json:
        _emit(json.dumps(res, ensure_ascii=False, indent=2), args.out)
    else:
        lines = [f"内存扫描：进程 {res['scanned_processes']} 个（跳过 {res['skipped_processes']}），"
                 f"读取 {res['scanned_bytes'] / 1048576:.1f} MB，命中 {res['count']} 项"
                 f"（{res['elapsed_seconds']}s）"]
        for f in res["findings"]:
            lines.append(f"- [{f['severity']}] pid={f['pid']} {f['process']} "
                         f"{f['rule']} @ {f.get('address', '?')}: {f.get('description', '')}")
        _emit("\n".join(lines), args.out)
    high = any(f.get("severity") in ("HIGH", "CRITICAL") for f in res.get("findings") or [])
    return 2 if high else 0


def cmd_tools(args: argparse.Namespace) -> int:
    tools = detect_memory_tools()
    text = json.dumps(tools, ensure_ascii=False, indent=2)
    _emit(text, args.out)
    return 0


def cmd_capture(args: argparse.Namespace) -> int:
    cfg = load_memscan_config()
    ext = cfg.get("external") or {}
    cap_dir = Path(str(ext.get("capture_dir") or "logs/memscan"))
    if not cap_dir.is_absolute():
        cap_dir = PROJECT_ROOT / cap_dir
    name = args.out_name or f"memdump_{time.strftime('%Y%m%d_%H%M%S')}.raw"
    res = capture_full_memory(
        cap_dir / name,
        dry_run=not args.real,
        require_admin=bool(ext.get("require_admin", True)),
        extra_dirs=ext.get("tools_dir") or [],
    )
    if args.json:
        _emit(json.dumps(res, ensure_ascii=False, indent=2), args.out)
    else:
        lines = [f"全内存抓取：ok={res['ok']} dry_run={res['dry_run']} tool={res['tool']}"]
        if res.get("command"):
            lines.append("命令：" + " ".join(str(c) for c in res["command"]))
        if res.get("sha256"):
            lines.append(f"sha256={res['sha256']} size={res['size']}")
        if res.get("error"):
            lines.append("错误：" + str(res["error"]))
        _emit("\n".join(lines), args.out)
    return 0 if res.get("ok") else 1


def cmd_schedule(args: argparse.Namespace) -> int:
    cfg = load_memscan_config()
    sc = ScheduleConfig.from_dict(cfg.get("schedule"))
    if not args.once and not sc.enabled:
        print("调度未启用（memscan/config.yaml schedule.enabled=false）。"
              "可加 --once 只跑一轮，或把 enabled 设为 true。")
        return 1
    sch = MemoryScanScheduler(sc, make_run_once(cfg))

    def _print_res(ext: bool, res: Any) -> None:
        print(f"[{time.strftime('%H:%M:%S')}] 扫描完成：命中 {res.get('count', 0)} 项"
              f"（external={'yes' if ext else 'no'}）", flush=True)
        if res.get("external_capture"):
            print("  外部抓取：" + json.dumps(res["external_capture"], ensure_ascii=False))

    if args.once:
        res = sch.tick(do_external=bool(sc.external_every))
        _print_res(bool(sc.external_every), res)
        return 0
    print(f"内存扫描调度启动：mode={sc.mode} next={sch.next_delay():.0f}s", flush=True)
    while True:
        delay = sch.next_delay()
        print(f"下次扫描在 {delay:.0f}s 后", flush=True)
        time.sleep(delay)
        res = sch.tick()
        _print_res(sch.runs % max(1, sc.external_every) == 0 if sc.external_every else False, res)


def cmd_selftest(args: argparse.Namespace) -> int:
    from memscan.selftest import run_selftest  # noqa: PLC0415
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


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m memscan.cli", description="内存扫描")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scan")
    p.add_argument("--pid", type=int, action="append", default=None)
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("tools")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_tools)

    p = sub.add_parser("capture")
    p.add_argument("--real", action="store_true", help="真正抓取（默认 dry-run）")
    p.add_argument("--out-name", default=None)
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_capture)

    p = sub.add_parser("schedule")
    p.add_argument("--once", action="store_true")
    p.set_defaults(func=cmd_schedule)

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
