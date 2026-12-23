#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""p2p/records.py — 同步记录的构造、规范化、签名与校验。

三类记录（全部是普通 dict，可 JSON 序列化）：
  ioc         {"kind":"ioc","type":"ip"|"domain","value":"...","confidence":0-100,
               "origin":"<node_id>","ts":...}
  host_state  {"kind":"host_state","host_id":"...","status":"compromised|suspected|clean",
               "detail":"...","origin":..., "ts":...}
  action      {"kind":"action","action":"block_ip|block_domain", "target":"...",
               "ttl_seconds":..., "reason":"...","origin":..., "ts":...}

记录 id = sha256(规范化后的内容) 前 24 hex —— 因此**同一条记录在任何节点上 id 相同**，
gossip 合并就是集合求并（grow-only），天然幂等、无需冲突解决。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any, Dict, Optional

__all__ = ["canonical", "record_id", "make_ioc", "make_host_state", "make_action",
           "sign", "verify_sig", "KINDS", "HOST_STATUSES"]

KINDS = ("ioc", "host_state", "action")
HOST_STATUSES = ("compromised", "suspected", "clean")


def canonical(obj: Any) -> bytes:
    """规范化 JSON（排序键、无空白）—— 用于 record_id 和签名。"""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def record_id(rec: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical(rec)).hexdigest()[:24]


def make_ioc(ioc_type: str, value: str, origin: str, *, confidence: int = 80,
             ts: Optional[float] = None) -> Dict[str, Any]:
    rec = {"kind": "ioc", "type": str(ioc_type).lower(), "value": str(value).strip(),
           "confidence": int(confidence), "origin": str(origin),
           "ts": float(ts if ts is not None else time.time())}
    rec["id"] = record_id({k: v for k, v in rec.items() if k != "id"})
    return rec


def make_host_state(host_id: str, status: str, origin: str, *,
                    detail: str = "", ts: Optional[float] = None) -> Dict[str, Any]:
    st = str(status).lower()
    if st not in HOST_STATUSES:
        raise ValueError(f"status 只能是 {HOST_STATUSES}")
    rec = {"kind": "host_state", "host_id": str(host_id), "status": st,
           "detail": str(detail or "")[:500], "origin": str(origin),
           "ts": float(ts if ts is not None else time.time())}
    rec["id"] = record_id({k: v for k, v in rec.items() if k != "id"})
    return rec


def make_action(action: str, target: str, origin: str, *, ttl_seconds: int = 3600,
                reason: str = "", ts: Optional[float] = None) -> Dict[str, Any]:
    rec = {"kind": "action", "action": str(action), "target": str(target).strip(),
           "ttl_seconds": int(ttl_seconds), "reason": str(reason or "")[:300],
           "origin": str(origin),
           "ts": float(ts if ts is not None else time.time())}
    rec["id"] = record_id({k: v for k, v in rec.items() if k != "id"})
    return rec


# --------------------------------------------------------------------------- #
#  通道签名（每对节点共享一个 secret，同 mesh 的 HMAC 方案）
# --------------------------------------------------------------------------- #

def sign(secret: str, method: str, path: str, ts: int, nonce: str, body: bytes) -> str:
    msg = f"{method}|{path}|{ts}|{nonce}|".encode("utf-8") + (body or b"")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_sig(secret: str, method: str, path: str, ts: int, nonce: str,
               body: bytes, sig: str) -> bool:
    want = sign(secret, method, path, ts, nonce, body)
    return hmac.compare_digest(want, str(sig or ""))
