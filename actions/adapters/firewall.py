#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""actions/adapters/firewall.py — 把 PDCERF 的 block_ip / block_domain 接到 firewall 包。

职责只是「翻译」：把 `Action.args` 交给 `firewall.manager.BlockManager`，把结果翻回
`ToolResult`。真正的安全闸门（白名单 / 两阶段确认 / 保护资产）在 ActionExecutor，
这里不再重复；后端实现（netsh / iptables / nft / ufw / http_api / plan）在
`firewall/backends/` 里，通过 `firewall/config.yaml: backend` 选择 —— **本文件与
任何具体防火墙无关**。

注意：
  * `force=True` 传给 BlockManager —— 因为到这里时动作已被 ActionExecutor 校验过
    （白名单 + 保护对象 + 两阶段确认），BlockManager 自己的「分值门槛」是给
    **自动路径**（ids 检测 → 自动封）用的，这里不再二次按分值拦。
  * 结果里带 `backend` / `handle` / `ttl_seconds`，便于审计与回滚
    （`python -m firewall.cli unblock <handle|ip>`）。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from actions.adapters.base import (Adapter, AdapterUnavailable, STATUS_FAILED,
                                   STATUS_OK, ToolContext, ToolResult)
from security.action_schema import Action

__all__ = ["FirewallAdapter"]


class FirewallAdapter(Adapter):
    name = "firewall"
    real_effects = True

    def __init__(self, cfg: Optional[Dict[str, Any]] = None) -> None:
        self.cfg: Dict[str, Any] = dict(cfg or {})
        self._mgr: Any = None

    # ------------------------------------------------------------------ #
    def _manager(self) -> Any:
        if self._mgr is None:
            from firewall.manager import BlockManager, load_config  # noqa: PLC0415
            self._mgr = BlockManager(load_config())
        return self._mgr

    def capabilities(self) -> Set[str]:
        return {"block_ip", "block_domain"}

    def health(self) -> Any:
        if not self.cfg.get("enabled", True):
            return False, "firewall 适配器未启用（adapters.firewall.enabled=false）"
        try:
            m = self._manager()
            ok, why = m.backend.health()
            return bool(ok), why
        except Exception as exc:  # noqa: BLE001
            return False, f"{type(exc).__name__}: {exc}"

    # ------------------------------------------------------------------ #
    def execute(self, action: Action, ctx: ToolContext) -> ToolResult:
        args: Dict[str, Any] = dict(action.args or {})
        mgr = self._manager()

        if action.name == "block_ip":
            ip = str(args.get("src_ip") or args.get("ip") or "").strip()
            direction = str(args.get("direction") or "outbound").strip().lower()
            ttl = args.get("ttl_seconds")
            port = int(args.get("port") or 0)
            if not ip:
                return ToolResult.denied(action.name, "block_ip 需要 src_ip")
            if ctx.dry_run:
                return ToolResult.planned(
                    action.name, self.name,
                    f"blockip {ip} direction={direction} ttl={ttl}（firewall backend={mgr.backend.name}）",
                    ip=ip, direction=direction, ttl_seconds=ttl, backend=mgr.backend.name)
            res = mgr.block(ip=ip, direction=direction, port=port,
                            ttl_seconds=int(ttl) if ttl else None,
                            reason=str(args.get("reason") or f"action:{ctx.case_id or 'agent'}"),
                            score=100, source="agent", ref=str(ctx.case_id or ""),
                            force=True)
            return self._to_result(action.name, res, ip=ip)

        if action.name == "block_domain":
            dom = str(args.get("domain") or "").strip()
            ttl = args.get("ttl_seconds")
            if not dom:
                return ToolResult.denied(action.name, "block_domain 需要 domain")
            if ctx.dry_run:
                return ToolResult.planned(
                    action.name, self.name, f"block domain {dom} ttl={ttl}",
                    domain=dom, ttl_seconds=ttl, backend=mgr.backend.name)
            res = mgr.block(domain=dom, ttl_seconds=int(ttl) if ttl else None,
                            reason=str(args.get("reason") or f"action:{ctx.case_id or 'agent'}"),
                            score=100, source="agent", ref=str(ctx.case_id or ""),
                            force=True)
            return self._to_result(action.name, res, domain=dom)

        return ToolResult.denied(action.name, f"firewall 适配器不支持动作 {action.name}")

    # ------------------------------------------------------------------ #
    def _to_result(self, action_name: str, res: Any, **extra: Any) -> ToolResult:
        out: Dict[str, Any] = dict(extra)
        out.update({"backend": res.backend, "handle": res.handle,
                    "detail": res.detail})
        obs = f"[firewall:{res.backend}] {res.detail}"
        if res.handle:
            obs += f"；回滚命令：python -m firewall.cli unblock {res.handle}"
        if res.ok:
            return ToolResult(ok=True, action=action_name, adapter=self.name,
                              status=STATUS_OK, output=out, observations=obs,
                              rollback=f"python -m firewall.cli unblock {res.handle}")
        return ToolResult(ok=False, action=action_name, adapter=self.name,
                          status=STATUS_FAILED, output=out,
                          error=res.detail, observations=obs)
