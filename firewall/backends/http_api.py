#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""firewall/backends/http_api.py — 远端防火墙 HTTP 接口后端（厂商无关）。

接口约定（JSON over HTTPS）：
  GET  {base_url}/health                  → 200
  POST {base_url}/block   {"ip","direction","port","proto","domain","ttl_seconds",
                            "reason","ref","rule_name"}  → {"ok": true, "handle": "..."}
  POST {base_url}/unblock {"handle": "..."}              → {"ok": true}
Header: `Authorization: Bearer <env BT_FW_API_KEY>`

用途：对接企业边界防火墙/云安全组的 HTTP API —— 只要对方提供这三个端点就能接进来，
无需为本项目改一行代码。
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Tuple

from firewall.base import (BlockResult, BlockSpec, FirewallBackend, register,
                           rule_name, validate_spec)

__all__ = ["HttpApiBackend"]


@register("http_api")
class HttpApiBackend(FirewallBackend):
    name = "http_api"
    real_effects = True

    def __init__(self, cfg: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(cfg)
        self.base_url = str(self.cfg.get("base_url") or "").rstrip("/")
        self.api_key_env = str(self.cfg.get("api_key_env") or "BT_FW_API_KEY")
        self.timeout = float(self.cfg.get("timeout", 10))
        self._key = os.environ.get(self.api_key_env, "")

    # ------------------------------------------------------------------ #
    def _headers(self) -> Dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self._key:
            h["Authorization"] = f"Bearer {self._key}"
        return h

    def _post(self, path: str, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(self.base_url + path, data=body,
                                     headers=self._headers(), method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                raw = r.read().decode("utf-8", "replace")
                try:
                    return int(r.status), json.loads(raw or "{}")
                except Exception:  # noqa: BLE001
                    return int(r.status), {}
        except urllib.error.HTTPError as exc:
            raw = ""
            try:
                raw = exc.read().decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                pass
            return int(exc.code), {"error": raw[:200]}
        except Exception as exc:  # noqa: BLE001
            return 0, {"error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------------ #
    def health(self) -> Tuple[bool, str]:
        if not self.base_url:
            return False, "未配置 base_url"
        if not self._key:
            return False, f"缺少 API key（环境变量 {self.api_key_env}）"
        try:
            req = urllib.request.Request(self.base_url + "/health",
                                         headers=self._headers(), method="GET")
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return (True, "") if int(r.status) == 200 else (False, f"health HTTP {r.status}")
        except Exception as exc:  # noqa: BLE001
            return False, f"不可达: {exc}"

    def capabilities(self) -> set:
        return {"block_ip", "block_domain"}

    def add(self, spec: BlockSpec) -> BlockResult:
        try:
            n = validate_spec(spec)
        except ValueError as exc:
            return BlockResult(ok=False, action="add", backend=self.name, detail=str(exc))
        payload = n.to_dict()
        payload["rule_name"] = rule_name(n)
        status, data = self._post("/block", payload)
        ok = 200 <= status < 300 and bool(data.get("ok", True))
        handle = str(data.get("handle") or rule_name(n))
        if not ok:
            return BlockResult(ok=False, action="add", backend=self.name, handle=handle,
                               detail=f"HTTP {status}: {str(data)[:200]}")
        return BlockResult(ok=True, action="add", backend=self.name, handle=handle,
                           detail=f"HTTP {status} ok")

    def remove(self, handle: str) -> BlockResult:
        status, data = self._post("/unblock", {"handle": handle})
        ok = 200 <= status < 300 and bool(data.get("ok", True))
        return BlockResult(ok=ok, action="remove", backend=self.name, handle=handle,
                           detail=(f"HTTP {status} ok" if ok
                                   else f"HTTP {status}: {str(data)[:200]}"))
