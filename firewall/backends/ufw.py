#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""firewall/backends/ufw.py — Ubuntu/Debian ufw 后端。

  outbound: `ufw deny out to <ip> [port <N> proto tcp]`
  inbound : `ufw deny in from <ip> [port <N> proto tcp]`
  both    : 两条都下
删除用同一参数 + `ufw delete ...`。
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

from firewall.base import (BlockResult, BlockSpec, FirewallBackend,
                           decode_spec_handle, encode_spec_handle, is_admin,
                           register, run_cmd, validate_spec)

__all__ = ["UfwBackend"]


@register("ufw")
class UfwBackend(FirewallBackend):
    name = "ufw"
    real_effects = True

    def __init__(self, cfg: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(cfg)
        self.bin = str(self.cfg.get("bin") or "ufw")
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
    def _dirs(direction: str) -> List[str]:
        if direction == "outbound":
            return ["out"]
        if direction == "inbound":
            return ["in"]
        return ["out", "in"]

    @staticmethod
    def _args(spec: BlockSpec, d: str) -> List[str]:
        a: List[str] = ["deny", d]
        if d == "out":
            a += ["to", spec.ip]
        else:
            a += ["from", spec.ip]
        if spec.port:
            a += ["port", str(spec.port)]
            if spec.proto in ("tcp", "udp"):
                a += ["proto", spec.proto]
        return a

    def add(self, spec: BlockSpec) -> BlockResult:
        try:
            n = validate_spec(spec)
        except ValueError as exc:
            return BlockResult(ok=False, action="add", backend=self.name, detail=str(exc))
        if not n.ip:
            return BlockResult(ok=False, action="add", backend=self.name,
                               detail="ufw 后端仅支持按 IP 封禁")
        handle = encode_spec_handle(n)
        for d in self._dirs(n.direction):
            argv = [self.bin, *self._args(n, d)]
            rc, out = self._run(argv, self.timeout)
            if rc != 0:
                return BlockResult(ok=False, action="add", backend=self.name, handle=handle,
                                   detail=f"dir={d} 失败(rc={rc}): {out[:200]}")
        return BlockResult(ok=True, action="add", backend=self.name, handle=handle,
                           detail="ufw 规则已添加")

    def remove(self, handle: str) -> BlockResult:
        try:
            spec = decode_spec_handle(handle)
        except ValueError as exc:
            return BlockResult(ok=False, action="remove", backend=self.name,
                               handle=handle, detail=str(exc))
        ok_any = False
        last = ""
        for d in self._dirs(spec.direction):
            argv = [self.bin, "delete", *self._args(spec, d)]
            rc, out = self._run(argv, self.timeout)
            if rc == 0:
                ok_any = True
            else:
                last = out[:200]
        return BlockResult(ok=ok_any, action="remove", backend=self.name, handle=handle,
                           detail="已删除 ufw 规则" if ok_any else f"删除失败：{last}")
