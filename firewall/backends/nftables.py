#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""firewall/backends/nftables.py — Linux nftables 后端（自建表 inet bt_block）。

建表/建链是幂等的（table 已存在会报错 → 忽略"File exists"类错误），
规则：`nft add rule inet bt_block output ip daddr <ip> drop`
删除：`nft delete rule inet bt_block output ip daddr <ip> drop`
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

from firewall.base import (BlockResult, BlockSpec, FirewallBackend,
                           decode_spec_handle, encode_spec_handle, is_admin,
                           register, run_cmd, validate_spec)

__all__ = ["NftablesBackend"]

_TABLE = "inet bt_block"


@register("nftables")
class NftablesBackend(FirewallBackend):
    name = "nftables"
    real_effects = True

    def __init__(self, cfg: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(cfg)
        self.bin = str(self.cfg.get("bin") or "nft")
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
    def _ensure_table(self) -> None:
        """建表 + 两个链（output/input）。已存在时报错可忽略。"""
        self._run([self.bin, "add", "table", _TABLE], self.timeout)
        self._run([self.bin, "add", "chain", _TABLE, "output",
                   "{", "type", "filter", "hook", "output", "priority", "0", ";",
                   "policy", "accept", ";", "}"], self.timeout)
        self._run([self.bin, "add", "chain", _TABLE, "input",
                   "{", "type", "filter", "hook", "input", "priority", "0", ";",
                   "policy", "accept", ";", "}"], self.timeout)

    @staticmethod
    def _chains(direction: str) -> List[str]:
        if direction == "outbound":
            return ["output"]
        if direction == "inbound":
            return ["input"]
        return ["output", "input"]

    @staticmethod
    def _match(spec: BlockSpec, chain: str) -> List[str]:
        a: List[str] = []
        if spec.ip:
            a += (["ip", "daddr", spec.ip] if chain == "output"
                  else ["ip", "saddr", spec.ip])
        if spec.proto in ("tcp", "udp"):
            a += [spec.proto, "dport" if chain == "output" else "sport", str(spec.port or 0)]
        a += ["drop"]
        return a

    def add(self, spec: BlockSpec) -> BlockResult:
        try:
            n = validate_spec(spec)
        except ValueError as exc:
            return BlockResult(ok=False, action="add", backend=self.name, detail=str(exc))
        if not n.ip:
            return BlockResult(ok=False, action="add", backend=self.name,
                               detail="nftables 后端仅支持按 IP 封禁")
        self._ensure_table()
        handle = encode_spec_handle(n)
        for chain in self._chains(n.direction):
            argv = [self.bin, "add", "rule", _TABLE, chain, *self._match(n, chain)]
            rc, out = self._run(argv, self.timeout)
            if rc != 0:
                return BlockResult(ok=False, action="add", backend=self.name, handle=handle,
                                   detail=f"chain={chain} 失败(rc={rc}): {out[:200]}")
        return BlockResult(ok=True, action="add", backend=self.name, handle=handle,
                           detail="nftables 规则已添加")

    def remove(self, handle: str) -> BlockResult:
        try:
            spec = decode_spec_handle(handle)
        except ValueError as exc:
            return BlockResult(ok=False, action="remove", backend=self.name,
                               handle=handle, detail=str(exc))
        ok_any = False
        last = ""
        for chain in self._chains(spec.direction):
            argv = [self.bin, "delete", "rule", _TABLE, chain, *self._match(spec, chain)]
            rc, out = self._run(argv, self.timeout)
            if rc == 0:
                ok_any = True
            else:
                last = out[:200]
        return BlockResult(ok=ok_any, action="remove", backend=self.name, handle=handle,
                           detail="已删除 nftables 规则" if ok_any else f"删除失败：{last}")
