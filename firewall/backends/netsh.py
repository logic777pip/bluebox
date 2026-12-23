#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""firewall/backends/netsh.py — Windows Defender 防火墙后端（netsh advfirewall）。

约定（与 integration/catalog.py 的 windows_firewall 绑定保持同一套命名）：
  规则名 = `BT-Block-<ip>`（带端口时 `BT-Block-<ip>_p<port>`，inbound 再加 `-in` 后缀）
  · 走 `netsh advfirewall firewall add rule ...`（shell=False 的 argv，无字符串拼接）
  · 只接受 IP（netsh 不认域名）；需要域名封禁请用其它后端或先解析成 IP
  · 需要管理员 —— 非管理员时 health() 直接 False，绝不假装成功
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

from firewall.base import (BlockResult, BlockSpec, FirewallBackend, is_admin,
                           register, rule_name, run_cmd, validate_spec)

__all__ = ["NetshBackend"]


@register("netsh")
class NetshBackend(FirewallBackend):
    name = "netsh"
    real_effects = True

    def __init__(self, cfg: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(cfg)
        self.netsh = str(self.cfg.get("netsh_path") or "netsh")
        self.timeout = float(self.cfg.get("timeout", 20))
        self._run = self.cfg.get("runner") or run_cmd

    # ------------------------------------------------------------------ #
    def health(self) -> Tuple[bool, str]:
        if os.name != "nt":
            return False, "仅 Windows"
        if not is_admin():
            return False, "需要管理员（UAC 提权）"
        rc, out = self._run([self.netsh, "/?"], 10)
        if rc == 127:
            return False, out[:120]
        return True, ""

    def capabilities(self) -> set:
        return {"block_ip"}

    # ------------------------------------------------------------------ #
    def _dirs(self, direction: str) -> List[str]:
        if direction == "outbound":
            return ["out"]
        if direction == "inbound":
            return ["in"]
        return ["out", "in"]

    def _name_for(self, base: str, d: str) -> str:
        return base if d == "out" else f"{base}-in"

    def _add_argv(self, spec: BlockSpec, d: str) -> Tuple[List[str], str]:
        name = self._name_for(rule_name(spec), d)
        argv = [self.netsh, "advfirewall", "firewall", "add", "rule",
                f"name={name}", f"dir={d}", "action=block"]
        if spec.ip:
            argv.append(f"remoteip={spec.ip}")
        if spec.proto in ("tcp", "udp"):
            argv.append(f"protocol={spec.proto.upper()}")
        if spec.port:
            argv.append(f"remoteport={spec.port}")
        argv += ["enable=yes", "profile=any"]
        return argv, name

    def add(self, spec: BlockSpec) -> BlockResult:
        try:
            n = validate_spec(spec)
        except ValueError as exc:
            return BlockResult(ok=False, action="add", backend=self.name, detail=str(exc))
        if not n.ip:
            return BlockResult(ok=False, action="add", backend=self.name,
                               detail="netsh 后端只支持按 IP 封禁（域名请先解析为 IP 或换后端）")
        handle = rule_name(n)
        details: List[str] = []
        for d in self._dirs(n.direction):
            argv, _nm = self._add_argv(n, d)
            rc, out = self._run(argv, self.timeout)
            if rc != 0:
                return BlockResult(ok=False, action="add", backend=self.name, handle=handle,
                                   detail=f"dir={d} 失败(rc={rc}): {out[:200]}")
            details.append(f"dir={d} rc=0")
        return BlockResult(ok=True, action="add", backend=self.name, handle=handle,
                           detail="; ".join(details))

    def remove(self, handle: str) -> BlockResult:
        names = [handle, handle + "-in"]
        removed: List[str] = []
        last_err = ""
        for nm in names:
            argv = [self.netsh, "advfirewall", "firewall", "delete", "rule", f"name={nm}"]
            rc, out = self._run(argv, self.timeout)
            if rc == 0:
                removed.append(nm)
            else:
                last_err = out[:200]
        if removed:
            return BlockResult(ok=True, action="remove", backend=self.name, handle=handle,
                               detail="已删除规则：" + ", ".join(removed))
        return BlockResult(ok=False, action="remove", backend=self.name, handle=handle,
                           detail=f"未找到可删除的规则（{last_err}）")
