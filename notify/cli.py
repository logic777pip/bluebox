#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""notify/cli.py — 告警邮件命令行。

    python -m notify.cli selftest
    python -m notify.cli check                 # 校验 notify/config.yaml
    python -m notify.cli test --subject "测试" --body "hello"   # 按配置发送测试邮件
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

from notify.dispatcher import AlertDispatcher, build_dispatcher  # noqa: E402
from notify.email_alert import EmailAlert, EmailConfig  # noqa: E402

CONFIG_PATH = PROJECT_ROOT / "notify" / "config.yaml"


def _load_cfg(path: Optional[str] = None) -> Dict[str, Any]:
    import yaml  # noqa: PLC0415
    p = Path(path) if path else CONFIG_PATH
    if not p.is_absolute():
        p = PROJECT_ROOT / p
    if not p.exists():
        return {}
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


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


def cmd_check(args: argparse.Namespace) -> int:
    cfg = _load_cfg(args.config)
    ec = EmailConfig.from_dict(cfg.get("email") or {})
    viol = EmailAlert(ec).validate()
    info = {"enabled": ec.enabled, "smtp_host": ec.smtp_host, "port": ec.smtp_port,
            "recipients": ec.recipients, "dry_run": ec.dry_run, "violations": viol}
    if args.json:
        _emit(json.dumps(info, ensure_ascii=False, indent=2), args.out)
    else:
        lines = [f"email.enabled={ec.enabled} smtp={ec.smtp_host}:{ec.smtp_port} "
                 f"收件人={ec.recipients} dry_run={ec.dry_run}"]
        if viol:
            lines.append("配置问题：")
            lines += [f"  - {v}" for v in viol]
        else:
            lines.append("配置校验通过")
        _emit("\n".join(lines), args.out)
    return 0 if not viol else 1


def cmd_test(args: argparse.Namespace) -> int:
    cfg = _load_cfg(args.config)
    c = EmailConfig.from_dict(cfg.get("email") or {})
    if args.dry_run:
        c.dry_run = True
    if args.to:
        c.recipients = [t.strip() for t in args.to.split(",") if t.strip()]
    res = EmailAlert(c).send(args.subject, args.body)
    _emit(json.dumps(res.to_dict(), ensure_ascii=False, indent=2), args.out)
    return 0 if res.ok else 1


def cmd_selftest(args: argparse.Namespace) -> int:
    from notify.selftest import run_selftest  # noqa: PLC0415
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


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m notify.cli", description="告警邮件")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("check")
    p.add_argument("--config", default=None)
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("test")
    p.add_argument("--config", default=None)
    p.add_argument("--subject", default="[BlueTeam] 测试告警")
    p.add_argument("--body", default="这是一封来自 blue-team-agent 的测试邮件。")
    p.add_argument("--to", default="", help="逗号分隔，覆盖配置收件人")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_test)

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
