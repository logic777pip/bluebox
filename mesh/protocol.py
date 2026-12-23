#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mesh/protocol.py — 多主机协作协议原语：规范化 JSON、HMAC 签名、重放防护。

信任模型（写清楚，避免误解）
--------------------------
* **节点 ↔ 协调器**：每个节点有独立 `node_id` + `token`（协商器创建节点时一次性下发）。
  请求用 token 对 `METHOD\nPATH\nTS\nNONCE\nBODY` 做 HMAC-SHA256；
  协调器用 `token` 验签。
* **管理员 ↔ 协调器**：用 `admin_key` 同样方式签名（`X-BT-Role: admin`）。
* **重放防护**：`X-BT-Ts` 必须落在 `skew` 窗口内（默认 300s）；
  `X-BT-Nonce` 在窗口内不可复用。
* **分布式审批**：审批结果只存在于协调器（持有 `admin_key` 的一侧），
  节点通过已认证的通道查询 "这个 proposal 是否已被批准"，**节点本地不持有审批密钥**。

注意：这是**对称密钥**模型（HMAC）。它能防篡改、防重放，但不提供"协调器被攻陷后
节点仍能拒绝伪造审批"的能力 —— 那需要非对称签名。本仓库不引入额外密码学依赖，
这一限制写在 `docs/PLATFORM.md` 的「信任边界」里，不藏着。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from typing import Any, Callable, Dict, Optional

__all__ = [
    "MESH_PROTOCOL_VERSION",
    "MeshError",
    "MeshAuthError",
    "MeshReplayError",
    "MeshProtocolError",
    "canonical_json",
    "sign_request",
    "verify_signature",
    "NonceCache",
    "new_token",
    "event_id",
]

MESH_PROTOCOL_VERSION = "1.0"
DEFAULT_CLOCK_SKEW = 300


class MeshError(RuntimeError):
    """mesh 层异常基类。"""


class MeshAuthError(MeshError):
    """认证失败（签名不匹配 / 未知节点 / 角色不符）。"""


class MeshReplayError(MeshError):
    """重放：nonce 在窗口内重复使用。"""


class MeshProtocolError(MeshError):
    """协议错误（时间戳超窗、字段缺失等）。"""


def canonical_json(obj: Any) -> bytes:
    """确定性 JSON 编码（用于签名/事件 id，键序与空白稳定）。"""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sign_request(secret: str, method: str, path: str, ts: int, nonce: str, body: bytes) -> str:
    """请求签名：HMAC-SHA256(secret, "METHOD\\nPATH\\nTS\\nNONCE\\n" + body)。"""
    msg = f"{method.upper()}\n{path}\n{int(ts)}\n{nonce}\n".encode("utf-8") + (body or b"")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_signature(secret: str, method: str, path: str, ts: int, nonce: str,
                     body: bytes, signature: str) -> bool:
    expect = sign_request(secret, method, path, ts, nonce, body)
    return hmac.compare_digest(expect, str(signature))


def new_token(nbytes: int = 24) -> str:
    return secrets.token_hex(nbytes)


def event_id(parts: Any) -> str:
    """由事件内容派生稳定的 id（用于幂等去重）。"""
    return hashlib.sha256(canonical_json(parts)).hexdigest()[:32]


class NonceCache:
    """带时间窗的 nonce 去重缓存（线程安全）。"""

    def __init__(self, ttl: int = DEFAULT_CLOCK_SKEW, max_size: int = 20000) -> None:
        self.ttl = int(ttl)
        self.max_size = int(max_size)
        self._seen: Dict[str, float] = {}
        self._lock = threading.Lock()

    def check(self, nonce: str, ts: int, *, now: Optional[float] = None) -> None:
        """校验并登记 nonce。超窗 → MeshProtocolError；重复 → MeshReplayError。"""
        now = time.time() if now is None else float(now)
        if not nonce or len(nonce) < 8:
            raise MeshProtocolError("nonce 缺失或过短")
        if abs(now - float(ts)) > self.ttl:
            raise MeshProtocolError(f"时间戳超出允许窗口（±{self.ttl}s）")
        with self._lock:
            self._prune(now)
            if nonce in self._seen:
                raise MeshReplayError("nonce 重复使用（重放）")
            self._seen[nonce] = now
            if len(self._seen) > self.max_size:
                # 极端情况下丢最旧的，保证内存有界
                for k in sorted(self._seen, key=self._seen.get)[: max(1, len(self._seen) // 4)]:
                    self._seen.pop(k, None)

    def _prune(self, now: float) -> None:
        cutoff = now - self.ttl * 2
        stale = [k for k, v in self._seen.items() if v < cutoff]
        for k in stale:
            self._seen.pop(k, None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)
