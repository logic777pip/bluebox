#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""firewall/backends/plan.py — 只记录意图的后端（不改任何防火墙）。

用途：演练 / 自测 / 没有权限时。`real_effects=False` —— 上层能据此区分
「真的改过防火墙」与「只是演了一下」。
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from firewall.base import (BlockResult, BlockSpec, FirewallBackend, register,
                           rule_name, validate_spec)

__all__ = ["PlanOnlyBackend"]


@register("plan")
class PlanOnlyBackend(FirewallBackend):
    name = "plan"
    real_effects = False

    def __init__(self, cfg: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(cfg)

    def health(self) -> Tuple[bool, str]:
        return True, "只记录意图（不动防火墙）"

    def add(self, spec: BlockSpec) -> BlockResult:
        try:
            n = validate_spec(spec)
        except ValueError as exc:
            return BlockResult(ok=False, action="add", backend=self.name, detail=str(exc))
        return BlockResult(ok=True, action="add", backend=self.name,
                           handle=rule_name(n),
                           detail=f"[plan] 未修改防火墙：将封禁 {n.ip or n.domain}"
                                  f"（{n.direction}/{n.proto}/{n.port or '*'}）",
                           dry_run=True)

    def remove(self, handle: str) -> BlockResult:
        return BlockResult(ok=True, action="remove", backend=self.name, handle=handle,
                           detail=f"[plan] 未修改防火墙：将撤销 {handle}", dry_run=True)
