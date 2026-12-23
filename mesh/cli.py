#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mesh/cli.py — 多主机协作命令行。

    # 协调器（中心节点）
    set BT_ADMIN_KEY=<强随机串>
    python -m mesh.cli serve --host 0.0.0.0 --port 8780 --state-dir logs/mesh

    # 创建节点（一次性拿到 token）
    python -m mesh.cli create-node --coordinator http://127.0.0.1:8780 --name web-01

    # 节点（每台主机上跑一个）
    python -m mesh.cli node --coordinator http://127.0.0.1:8780 \
        --node-id n-xxxx --token <token> --interval 10

    # 下发任务 / 审批 / 看案例
    python -m mesh.cli dispatch --node n-xxxx --kind action \
        --action query_logs --args-file actions/examples/args_query_logs.json --case-id INC-1
    python -m mesh.cli approve --proposal <pid> --decision approve --approver sec-lead
    python -m mesh.cli case --case-id INC-1
    python -m mesh.cli tasks --node n-xxxx
    python -m mesh.cli approvals

所有管理员命令都从环境变量（默认 `BT_ADMIN_KEY`）读密钥，不落配置文件。
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from mesh.coordinator import Coordinator  # noqa: E402
from mesh.node import NodeAgent, NodeConfig  # noqa: E402
from mesh.store import MeshStore  # noqa: E402
from mesh.transport import MeshApiError, MeshClient, MeshHTTPServer, MeshTransportError  # noqa: E402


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


def _admin_key(args: argparse.Namespace) -> str:
    env_name = getattr(args, "admin_key_env", "BT_ADMIN_KEY") or "BT_ADMIN_KEY"
    key = os.environ.get(env_name, "")
    if not key and getattr(args, "admin_key_file", ""):
        key = Path(args.admin_key_file).read_text(encoding="utf-8").strip()
    if not key:
        print(f"缺少管理员密钥：请设置环境变量 {env_name}（或 --admin-key-file）", file=sys.stderr)
        raise SystemExit(2)
    return key


def _admin(args: argparse.Namespace) -> MeshClient:
    return MeshClient(args.coordinator, timeout=float(getattr(args, "timeout", 10.0)))


def _acall(args: argparse.Namespace, method: str, path: str,
           payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    key = _admin_key(args)
    return _admin(args).request(method, path, role="admin", ident="admin",
                                secret=key, payload=payload)


# --------------------------------------------------------------------------- #
#  coordinator / node
# --------------------------------------------------------------------------- #

def cmd_serve(args: argparse.Namespace) -> int:
    key = _admin_key(args)
    state_dir = (PROJECT_ROOT / args.state_dir) if args.state_dir else None
    store = MeshStore(state_dir=state_dir, approvals_required=args.approvals_required)
    coord = Coordinator(admin_key=key, store=store,
                        approvals_required=args.approvals_required)
    ctx = None
    if args.tls_cert and args.tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.tls_cert, args.tls_key)
    srv = MeshHTTPServer(coord, host=args.host, port=args.port, ssl_context=ctx).start()
    print(f"协调器已启动：{srv.base_url}  approvals_required={args.approvals_required}")
    print("按 Ctrl-C 停止")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n正在停止…")
    finally:
        srv.stop()
    return 0


def cmd_node(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config) if args.config else None
    raw: Dict[str, Any] = {}
    if cfg_path and cfg_path.exists():
        import yaml  # noqa: PLC0415
        raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        raw = raw.get("mesh", raw) if isinstance(raw, dict) else {}
    node_cfg = {
        "node_id": args.node_id or raw.get("node_id", ""),
        "coordinator_url": args.coordinator or raw.get("coordinator_url", ""),
        "token": args.token or raw.get("token", "") or os.environ.get(args.token_env, ""),
        "heartbeat_seconds": float(args.interval or raw.get("heartbeat_seconds", 10)),
        "spool_dir": args.spool_dir or raw.get("spool_dir") or "logs/mesh/spool",
        "timeout": float(raw.get("timeout", 10)),
    }
    cfg = NodeConfig.from_dict(node_cfg, base_dir=PROJECT_ROOT)
    agent = NodeAgent(cfg)
    if args.once:
        summary = agent.run_once()
        print(json.dumps(summary, ensure_ascii=False))
        return 0 if summary.get("online") else 1
    print(f"节点 {cfg.node_id} 已启动 → {cfg.coordinator_url}")
    try:
        agent.run_forever(interval=cfg.heartbeat_seconds)
    except KeyboardInterrupt:
        print("\n节点停止")
    return 0


# --------------------------------------------------------------------------- #
#  管理命令
# --------------------------------------------------------------------------- #

def cmd_create_node(args: argparse.Namespace) -> int:
    resp = _acall(args, "POST", "/v1/admin/nodes",
                  {"name": args.name, "labels": {"site": args.site} if args.site else {}})
    out = {"node": resp["node"], "token": resp["token"]}
    if args.json:
        _emit(json.dumps(out, ensure_ascii=False, indent=2), args.out)
    else:
        _emit(
            f"节点已创建：{resp['node']['node_id']}（{args.name}）\n"
            f"token（只显示一次，立即写入节点配置）: {resp['token']}\n"
            f"节点启动：python -m mesh.cli node --coordinator {args.coordinator} "
            f"--node-id {resp['node']['node_id']} --token <token>",
            args.out,
        )
    return 0


def cmd_nodes(args: argparse.Namespace) -> int:
    resp = _acall(args, "GET", "/v1/admin/nodes")
    if args.json:
        _emit(json.dumps(resp, ensure_ascii=False, indent=2), args.out)
        return 0
    lines = [f"节点 {len(resp['nodes'])} 个"]
    for n in resp["nodes"]:
        caps = n.get("capabilities") or {}
        lines.append(f"- {n['node_id']} {n['name']} online={n['online']} status={n['status']} "
                     f"host={n.get('host','')} actions={len(caps.get('actions') or [])} "
                     f"tools={len(caps.get('tools') or [])}")
    _emit("\n".join(lines), args.out)
    return 0


def cmd_dispatch(args: argparse.Namespace) -> int:
    payload = {"node": args.node, "kind": args.kind, "case_id": args.case_id or ""}
    if args.kind == "action":
        if args.args_file:
            p = Path(args.args_file)
            if not p.is_absolute():
                p = PROJECT_ROOT / p
            act_args = json.loads(p.read_text(encoding="utf-8"))
        else:
            act_args = json.loads(args.args or "{}")
        payload["payload"] = {"action": args.action, "args": act_args,
                              "rationale": args.rationale or ""}
    else:
        payload["payload"] = json.loads(args.args or "{}")
    resp = _acall(args, "POST", "/v1/admin/tasks", payload)
    _emit(json.dumps(resp, ensure_ascii=False, indent=2), args.out)
    return 0


def cmd_tasks(args: argparse.Namespace) -> int:
    q = []
    if args.node:
        q.append(f"node={args.node}")
    if args.status:
        q.append(f"status={args.status}")
    resp = _acall(args, "GET", "/v1/admin/tasks" + ("?" + "&".join(q) if q else ""))
    if args.json:
        _emit(json.dumps(resp, ensure_ascii=False, indent=2), args.out)
        return 0
    lines = [f"任务 {len(resp['tasks'])} 条"]
    for t in resp["tasks"]:
        extra = ""
        if t["status"] in ("done", "failed") and t.get("result"):
            r = t["result"]
            extra = f" → status={r.get('status', '')} ok={r.get('ok', '')}"
        lines.append(f"- {t['task_id']} node={t['node']} kind={t['kind']} {t['status']}{extra}")
    _emit("\n".join(lines), args.out)
    return 0


def cmd_approvals(args: argparse.Namespace) -> int:
    q = f"?node={args.node}" if args.node else ""
    resp = _acall(args, "GET", "/v1/admin/approvals" + q)
    if args.json:
        _emit(json.dumps(resp, ensure_ascii=False, indent=2), args.out)
        return 0
    lines = [f"审批单 {len(resp['approvals'])} 张"]
    for a in resp["approvals"]:
        lines.append(f"- {a['proposal_id']} {a['action']} [{a['status']}] "
                     f"{len(a['approvers'])}/{a['required']} approvers={a['approvers']} "
                     f"case={a['case_id']} node={a['node']}")
    _emit("\n".join(lines), args.out)
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    resp = _acall(args, "POST", f"/v1/admin/approvals/{args.proposal}",
                  {"decision": args.decision, "approver": args.approver})
    _emit(json.dumps(resp, ensure_ascii=False, indent=2), args.out)
    return 0


def cmd_case(args: argparse.Namespace) -> int:
    resp = _acall(args, "GET", f"/v1/admin/cases/{args.case_id}")
    if args.json:
        _emit(json.dumps(resp, ensure_ascii=False, indent=2), args.out)
        return 0
    lines = [f"案例 {args.case_id}: {resp['event_count']} 个事件，节点 {resp['nodes']}"]
    for e in resp["events"]:
        lines.append(f"  +{e.get('ts', 0):.0f} [{e.get('kind')}] node={e.get('node')} "
                     f"{json.dumps(e.get('payload', {}), ensure_ascii=False)[:160]}")
    for a in resp.get("approvals", []):
        lines.append(f"  审批 {a['proposal_id']} {a['action']} {a['status']} "
                     f"{a['approvers']}/{a['required']}")
    _emit("\n".join(lines), args.out)
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    from mesh.selftest import run_selftest  # noqa: PLC0415
    result = run_selftest()
    if args.json:
        _emit(json.dumps(result, ensure_ascii=False, indent=2), args.out)
    else:
        lines = []
        for c in result["checks"]:
            lines.append(f"[{'PASS' if c['ok'] else 'FAIL'}] {c['name']}")
            if c["detail"]:
                lines.append(f"        {c['detail']}")
        lines.append(f"\n通过 {result['passed']} / 失败 {result['failed']} / 共 {result['total']}")
        _emit("\n".join(lines), args.out)
    return 0 if result["failed"] == 0 else 1


# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m mesh.cli", description="blue-team 多主机协作")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common_admin(p: argparse.ArgumentParser) -> None:
        p.add_argument("--coordinator", default=os.environ.get("BT_COORDINATOR", "http://127.0.0.1:8780"))
        p.add_argument("--admin-key-env", default="BT_ADMIN_KEY")
        p.add_argument("--admin-key-file", default="")
        p.add_argument("--timeout", type=float, default=10.0)
        p.add_argument("--json", action="store_true")
        p.add_argument("--out", default=None, help="把输出写入 UTF-8 文件（PowerShell 防乱码）")

    p = sub.add_parser("serve", help="启动协调器")
    common_admin(p)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8780)
    p.add_argument("--state-dir", default="logs/mesh")
    p.add_argument("--approvals-required", type=int, default=1)
    p.add_argument("--tls-cert", default="")
    p.add_argument("--tls-key", default="")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("node", help="启动节点代理")
    p.add_argument("--coordinator", default="")
    p.add_argument("--node-id", default="")
    p.add_argument("--token", default="")
    p.add_argument("--token-env", default="BT_NODE_TOKEN")
    p.add_argument("--config", default="")
    p.add_argument("--interval", type=float, default=None)
    p.add_argument("--spool-dir", default="")
    p.add_argument("--once", action="store_true", help="只跑一轮（用于冒烟/调试）")
    p.set_defaults(func=cmd_node)

    p = sub.add_parser("create-node", help="创建节点并发放 token")
    common_admin(p)
    p.add_argument("--name", required=True)
    p.add_argument("--site", default="")
    p.set_defaults(func=cmd_create_node)

    p = sub.add_parser("nodes", help="列出节点")
    common_admin(p)
    p.set_defaults(func=cmd_nodes)

    p = sub.add_parser("dispatch", help="下发任务")
    common_admin(p)
    p.add_argument("--node", required=True, help="节点 id，或 * 广播")
    p.add_argument("--kind", default="action", choices=["action", "probe", "discover"])
    p.add_argument("--action", default="")
    p.add_argument("--args", default="{}")
    p.add_argument("--args-file", default="")
    p.add_argument("--rationale", default="")
    p.add_argument("--case-id", default="")
    p.set_defaults(func=cmd_dispatch)

    p = sub.add_parser("tasks", help="列出任务")
    common_admin(p)
    p.add_argument("--node", default="")
    p.add_argument("--status", default="")
    p.set_defaults(func=cmd_tasks)

    p = sub.add_parser("approvals", help="列出审批单")
    common_admin(p)
    p.add_argument("--node", default="")
    p.set_defaults(func=cmd_approvals)

    p = sub.add_parser("approve", help="审批不可逆动作")
    common_admin(p)
    p.add_argument("--proposal", required=True)
    p.add_argument("--decision", default="approve", choices=["approve", "reject"])
    p.add_argument("--approver", default="admin")
    p.set_defaults(func=cmd_approve)

    p = sub.add_parser("case", help="查看案例聚合视图")
    common_admin(p)
    p.add_argument("--case-id", required=True)
    p.set_defaults(func=cmd_case)

    p = sub.add_parser("selftest", help="运行自检")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_selftest)

    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except MeshApiError as exc:
        print(f"协调器返回错误：{exc}", file=sys.stderr)
        return 2
    except MeshTransportError as exc:
        print(f"无法连接协调器：{exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
