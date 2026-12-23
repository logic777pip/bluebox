#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""firewall/backends/iptables.py — Linux iptables 后端。

规则：`iptables -I OUTPUT -d <ip> [-p tcp --dport N] -m comment --comment BT-Block -j DROP`
（inbound 用 `-I INPUT -s <ip>`；both 两条都加）
handle 是可逆的 `direction|ip|proto|port` 字符串（删规则要同一份参数）。
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

from firewall.base import (BlockResult, BlockSpec, FirewallBackend,
                           decode_spec_handle, encode_spec_handle, is_admin,
                           register, run_cmd, validate_spec)

__all__ = ["IptablesBackend"]


@register("iptables")
class IptablesBackend(FirewallBackend):
    name = "iptables"
    real_effects = True

    def __init__(self, cfg: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(cfg)
        self.bin = str(self.cfg.get("bin") or "iptables")
        self.timeout = float(self.cfg.get("timeout", 20))
        self._run = self.cfg.get("runner") or run_cmd

    def health(self) -> Tuple[bool, str]:
        if os.name == "nt":
            return False, "仅 POSIX"
        if not is_admin():
            return False, "需要 root"
        rc, out = self._run([self.bin, "--version"], 10)
        if rc != 0:
            return False, out[:120]
        return True, ""

    # ------------------------------------------------------------------ #
    @staticmethod
    def _chains(direction: str) -> List[str]:
        if direction == "outbound":
            return ["OUTPUT"]
        if direction == "inbound":
            return ["INPUT"]
        return ["OUTPUT", "INPUT"]

    @staticmethod
    def _match(spec: BlockSpec, chain: str) -> List[str]:
        a: List[str] = []
        if spec.proto in ("tcp", "udp"):
            a += ["-p", spec.proto]
            if spec.port:
                a += ["--dport", str(spec.port)]
        if spec.ip:
            a += ["-d", spec.ip] if chain == "OUTPUT" else ["-s", spec.ip]
        a += ["-m", "comment", "--comment", "BT-Block", "-j", "DROP"]
        return a

    def add(self, spec: BlockSpec) -> BlockResult:
        try:
            n = validate_spec(spec)
        except ValueError as exc:
            return BlockResult(ok=False, action="add", backend=self.name, detail=str(exc))
        if not n.ip:
            return BlockResult(ok=False, action="add", backend=self.name,
                               detail="iptables 后端仅支持按 IP 封禁")
        handle = encode_spec_handle(n)
        for chain in self._chains(n.direction):
            argv = [self.bin, "-I", chain, *self._match(n, chain)]
            rc, out = self._run(argv, self.timeout)
            if rc != 0:
                return BlockResult(ok=False, action="add", backend=self.name, handle=handle,
                                   detail=f"chain={chain} 失败(rc={rc}): {out[:200]}")
        return BlockResult(ok=True, action="add", backend=self.name, handle=handle,
                           detail="iptables 规则已添加")

    def remove(self, handle: str) -> BlockResult:
        try:
            spec = decode_spec_handle(handle)
        except ValueError as exc:
            return BlockResult(ok=False, action="remove", backend=self.name,
                               handle=handle, detail=str(exc))
        ok_any = False
        last = ""
        for chain in self._chains(spec.direction):
            argv = [self.bin, "-D", chain, *self._match(spec, chain)]
            rc, out = self._run(argv, self.timeout)
            if rc == 0:
                ok_any = True
            else:
                last = out[:200]
        return BlockResult(ok=ok_any, action="remove", backend=self.name, handle=handle,
                           detail="已删除 iptables 规则" if ok_any else f"删除失败：{last}")
