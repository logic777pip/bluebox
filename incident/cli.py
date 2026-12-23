#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incident/cli.py — 事件响应命令行（证据 / 备份 / 恢复 / 样本保全）。

    python -m incident.cli selftest [--json] [--out file]
    python -m incident.cli cases
    python -m incident.cli snapshot [--json] [--out file]
    python -m incident.cli backup --case IR-xxx [--strategy vss|copy|command] [--real]
    python -m incident.cli restore-plan --case IR-xxx
    python -m incident.cli restore --case IR-xxx [--confirm] [--real]
    python -m incident.cli respond --alert-file a.txt [--verdict attack] [--severity HIGH]
                                   [--sample path]... [--case IR-xxx]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from incident.backup import BackupConfig, BackupManager  # noqa: E402
from incident.evidence import EvidenceVault, collect_system_snapshot  # noqa: E402
from incident.responder import IncidentResponder, ResponderConfig  # noqa: E402
from security.win_compat import enable_utf8_stdio  # noqa: E402

DEFAULT_CONFIG = PROJECT_ROOT / "incident" / "config.yaml"


def _load_cfg() -> Dict[str, Any]:
    try:
        import yaml  # noqa: PLC0415
        return yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001
        return {}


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


def _managers(args: argparse.Namespace) -> tuple:
    cfg = _load_cfg()
    bcfg = BackupConfig.from_dict(cfg.get("backup"))
    if getattr(args, "strategy", None):
        bcfg.strategy = str(args.strategy).lower()
    if getattr(args, "real", False):
        bcfg.dry_run = False
    vault = EvidenceVault(PROJECT_ROOT / str(cfg.get("evidence_root") or "logs/evidence"),
                          mask_ip=bool(cfg.get("mask_ip", True)))
    bm = BackupManager(bcfg, root=PROJECT_ROOT)
    return cfg, vault, bm


def cmd_selftest(args: argparse.Namespace) -> int:
    from incident.selftest import run_selftest  # noqa: PLC0415
    res = run_selftest()
    if args.json:
        _emit(json.dumps(res, ensure_ascii=False, indent=2), args.out)
    else:
        lines = [f"[{'PASS' if c['ok'] else 'FAIL'}] {c['name']}"
                 + ("" if c["ok"] else f"  | {c['detail']}") for c in res["checks"]]
        lines.append(f"\n通过 {res['passed']} / 失败 {res['failed']} / 共 {res['total']}")
        _emit("\n".join(lines), args.out)
    return 0 if res["failed"] == 0 else 1


def cmd_cases(args: argparse.Namespace) -> int:
    _cfg, vault, _bm = _managers(args)
    cases = vault.list_cases()
    lines = [f"证据库案件 {len(cases)} 个："] + [f"- {c}" for c in cases]
    _emit("\n".join(lines), args.out)
    return 0


def cmd_snapshot(args: argparse.Namespace) -> int:
    cfg = _load_cfg()
    snap = collect_system_snapshot(mask_ip=bool(cfg.get("mask_ip", True)),
                                   max_processes=int(cfg.get("snapshot_max_processes") or 200))
    text = json.dumps(snap, ensure_ascii=False, indent=2, default=str)
    if args.out or args.json:
        _emit(text, args.out)
    else:
        print(f"主机 {snap.get('hostname')} | {snap.get('platform')}")
        print(f"进程 {len(snap.get('processes') or [])} 个，连接 {len(snap.get('connections') or [])} 条")
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    _cfg, _vault, bm = _managers(args)
    targets = args.target or None
    rec = bm.create(args.case, targets=targets, dry_run=None)
    text = json.dumps(rec.to_dict(), ensure_ascii=False, indent=2)
    if args.json:
        _emit(text, args.out)
    else:
        lines = [f"备份 {args.case}：strategy={rec.strategy} dry_run={rec.dry_run} ok={rec.ok}",
                 f"  文件 {rec.copied_files} 个 / {rec.copied_bytes} 字节"
                 + ("（已截断）" if rec.truncated else ""),
                 f"  manifest: {rec.manifest_path}"]
        for c in rec.commands[:20]:
            lines.append("  $ " + c)
        for e in rec.errors:
            lines.append("  ! " + e)
        _emit("\n".join(lines), args.out)
    return 0 if rec.ok else 1


def cmd_restore_plan(args: argparse.Namespace) -> int:
    _cfg, _vault, bm = _managers(args)
    path = bm.restore_plan(args.case)
    print(f"恢复脚本已生成：{path}")
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    _cfg, _vault, bm = _managers(args)
    res = bm.restore(args.case, confirm=bool(args.confirm), dry_run=not bool(args.real))
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


def cmd_respond(args: argparse.Namespace) -> int:
    cfg, vault, bm = _managers(args)
    alert = ""
    if args.alert_file:
        p = Path(args.alert_file)
        if not p.is_absolute():
            p = PROJECT_ROOT / p
        alert = p.read_text(encoding="utf-8", errors="replace")
    elif args.alert:
        alert = args.alert
    responder = IncidentResponder(
        vault=vault, backup=bm, cfg=ResponderConfig.from_dict(cfg), root=PROJECT_ROOT)
    res = responder.handle(args.case, alert=alert, verdict=args.verdict,
                           severity=args.severity, answer=args.answer or "",
                           details={"attack_strict": bool(args.attack_strict)},
                           samples=args.sample or None, source="cli")
    print(json.dumps(res, ensure_ascii=False, indent=2, default=str))
    return 0 if res.get("ok") else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m incident.cli", description="事件响应")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("selftest")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_selftest)

    p = sub.add_parser("cases")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_cases)

    p = sub.add_parser("snapshot")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_snapshot)

    p = sub.add_parser("backup")
    p.add_argument("--case", required=True)
    p.add_argument("--target", action="append", default=None)
    p.add_argument("--strategy", choices=["vss", "copy", "command"], default=None)
    p.add_argument("--real", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_backup)

    p = sub.add_parser("restore-plan")
    p.add_argument("--case", required=True)
    p.set_defaults(func=cmd_restore_plan)

    p = sub.add_parser("restore")
    p.add_argument("--case", required=True)
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--real", action="store_true")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("respond")
    p.add_argument("--case", default=None)
    p.add_argument("--alert", default="")
    p.add_argument("--alert-file", default=None)
    p.add_argument("--verdict", default="unclear")
    p.add_argument("--severity", default="MEDIUM")
    p.add_argument("--answer", default="")
    p.add_argument("--sample", action="append", default=None)
    p.add_argument("--attack-strict", action="store_true")
    p.set_defaults(func=cmd_respond)
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    enable_utf8_stdio()
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
