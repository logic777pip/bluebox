#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""integration/cli.py — 外部集成命令行。

    python -m integration.cli discover            # 自动发现本机安全工具（写清单）
    python -m integration.cli discover --apply    # 预览「发现结果 → actions 配置」的改动
    python -m integration.cli discover --apply --write   # 真实写入（带 .bak 备份）
    python -m integration.cli bindings            # 展示生成的命令行绑定
    python -m integration.cli mcp-serve           # 以 MCP stdio 服务端运行（给外部 Agent 用）
    python -m integration.cli agents              # 列出已配置的自定义 Agent
    python -m integration.cli selftest            # 集成层自检
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from integration.bindings import (  # noqa: E402
    DEFAULT_INVENTORY_REL,
    apply_inventory_to_actions_config,
    bindings_from_inventory,
)
from integration.discovery import (  # noqa: E402
    INVENTORY_PATH,
    discover_inventory,
    inventory_summary,
    load_inventory,
)

ACTIONS_CONFIG = PROJECT_ROOT / "actions" / "config.yaml"
AGENT_CONFIG = PROJECT_ROOT / "agent" / "config.yaml"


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


def cmd_discover(args: argparse.Namespace) -> int:
    inv = discover_inventory(with_version=args.with_version, save=True)
    if args.json:
        _emit(json.dumps(inv, ensure_ascii=False, indent=2), args.out)
    else:
        _emit(inventory_summary(inv), args.out)

    if args.apply or args.write:
        import yaml  # noqa: PLC0415
        cfg_path = ACTIONS_CONFIG
        cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        new_cfg, changes = apply_inventory_to_actions_config(cfg, inv)
        print("\n发现结果 → actions/config.yaml 的改动：")
        for c in changes or ["（无改动）"]:
            print("  -", c)
        if args.write and changes:
            backup = cfg_path.with_suffix(".yaml.bak")
            shutil.copy2(cfg_path, backup)
            cfg_path.write_text(yaml.safe_dump(new_cfg, allow_unicode=True, sort_keys=False),
                                encoding="utf-8")
            print(f"已写入 {cfg_path}（备份 {backup.name}）")
        elif changes and not args.write:
            print("（预览模式；加 --write 才真正写入）")
    return 0


def cmd_bindings(args: argparse.Namespace) -> int:
    inv = load_inventory(INVENTORY_PATH)
    if inv is None:
        print("尚未发现安全工具；先运行：python -m integration.cli discover", file=sys.stderr)
        return 1
    bindings = bindings_from_inventory(inv)
    if args.json:
        _emit(json.dumps([b.to_dict() for b in bindings], ensure_ascii=False, indent=2), args.out)
        return 0
    lines = [f"命令行绑定 {len(bindings)} 条（来自 {inv.get('count', 0)} 个已发现工具）"]
    for b in bindings:
        lines.append(f"- {b.action} ← {b.tool_name} ({b.executable})"
                     f"{'  [需管理员]' if b.requires_admin else ''}")
        lines.append(f"    argv: {' '.join(b.argv_template)}")
        if b.notes:
            lines.append(f"    说明: {b.notes[:160]}")
    _emit("\n".join(lines), args.out)
    return 0


def cmd_mcp_serve(args: argparse.Namespace) -> int:
    from integration.mcp.server import main as mcp_main  # noqa: PLC0415
    argv = []
    if args.no_propose:
        argv.append("--no-propose")
    if args.intel:
        argv.append("--intel")
    if args.kb:
        argv.append("--kb")
    return mcp_main(argv)


def cmd_agents(args: argparse.Namespace) -> int:
    import yaml  # noqa: PLC0415
    cfg = yaml.safe_load(AGENT_CONFIG.read_text(encoding="utf-8")) or {}
    sec = cfg.get("peer_agents") or {}
    agents = sec.get("agents") or []
    if args.json:
        _emit(json.dumps({"enabled": bool(sec.get("enabled", False)), "agents": agents},
                         ensure_ascii=False, indent=2), args.out)
        return 0
    lines = [f"自定义 Agent：enabled={bool(sec.get('enabled', False))}  数量={len(agents)}"]
    for a in agents:
        lines.append(f"- {a.get('name')} [{a.get('kind', 'command')}] "
                     f"timeout={a.get('timeout', 30)} allow_actions={a.get('allow_actions') or []}")
        if a.get("description"):
            lines.append(f"    {a['description']}")
    _emit("\n".join(lines), args.out)
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    from integration.selftest import run_selftest  # noqa: PLC0415
    result = run_selftest()
    if args.json:
        _emit(json.dumps(result, ensure_ascii=False, indent=2), args.out)
    else:
        lines = []
        for c in result["checks"]:
            lines.append(f"[{'PASS' if c['ok'] else 'FAIL'}] {c['name']}")
            if c["detail"]:
                lines.append(f"        {c['detail']}")
        lines.append(f"\n通过 {result['passed']} / 失败 {result['failed']} / "
                     f"跳过 {result['skipped']} / 共 {result['total']}")
        _emit("\n".join(lines), args.out)
    return 0 if result["failed"] == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m integration.cli",
                                 description="安全工具发现 / MCP / 自定义 Agent")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("discover", help="发现本机安全工具")
    p.add_argument("--with-version", action="store_true", help="尝试执行 --version（慢，可选）")
    p.add_argument("--apply", action="store_true", help="预览对 actions/config.yaml 的改动")
    p.add_argument("--write", action="store_true", help="把改动写入 actions/config.yaml（带备份）")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_discover)

    p = sub.add_parser("bindings", help="列出命令行绑定")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_bindings)

    p = sub.add_parser("mcp-serve", help="以 MCP stdio 服务端运行")
    p.add_argument("--no-propose", action="store_true")
    p.add_argument("--intel", action="store_true")
    p.add_argument("--kb", action="store_true")
    p.set_defaults(func=cmd_mcp_serve)

    p = sub.add_parser("agents", help="列出自定义 Agent")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_agents)

    p = sub.add_parser("selftest", help="运行自检")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_selftest)

    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
