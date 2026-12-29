#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""taskhub/envelope.py — 非本机（白名单主机）请求的加密信封。

信封（JSON）：
    {
      "v": 1, "kid": "oakridge-task", "ts": <unix 秒>,
      "nonce": "<base64, 12 字节>",
      "alg": "AES-256-GCM+HMAC-SHA256",
      "ct": "<base64 密文>", "tag": "<base64 GCM tag>",
      "mac": "<hex HMAC-SHA256>"
    }

密钥派生（与 oakridge `src/bus.rs` 逐字节同口径）：
    master = hexdecode(token) 若解码后 >= 32 字节，否则 sha256(token)
    enc_key = HMAC-SHA256(master, "bluebox-task-enc")
    mac_key = HMAC-SHA256(master, "bluebox-task-mac")
    mac = HMAC-SHA256(mac_key, canonical_json(信封去掉 mac))   # 键排序、紧凑、无空格

验证顺序：字段完整性 → MAC（先于解密，拒绝伪造）→ 时间戳窗口 → nonce 防重放 → AES-GCM 解密。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import threading
import time
from collections import OrderedDict
from typing import Any, Dict, Optional

from . import aesgcm

__all__ = [
    "EnvelopeError", "ReplayError", "NonceCache",
    "derive_keys", "canonical", "seal", "unseal", "ALG",
]

ALG = "AES-256-GCM+HMAC-SHA256"


class EnvelopeError(ValueError):
    """信封格式 / MAC / 解密 / 时间戳错误。"""


class ReplayError(EnvelopeError):
    """nonce 重放。"""


class NonceCache:
    """有界 nonce 去重表（进程内）。窗口外的旧 nonce 会自然淘汰。"""

    def __init__(self, max_size: int = 4096) -> None:
        self._d: "OrderedDict[str, float]" = OrderedDict()
        self._max = max(64, int(max_size))
        self._lock = threading.Lock()

    def check_and_add(self, nonce: str) -> bool:
        """未见过返回 True 并登记；见过返回 False。"""
        with self._lock:
            if nonce in self._d:
                return False
            self._d[nonce] = time.time()
            while len(self._d) > self._max:
                self._d.popitem(last=False)
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._d)


def master_bytes(token: str) -> bytes:
    t = (token or "").strip()
    try:
        b = bytes.fromhex(t)
    except ValueError:
        b = b""
    if len(b) >= 32:
        return b
    return hashlib.sha256(t.encode("utf-8")).digest()


def derive_keys(token: str):
    m = master_bytes(token)
    enc_key = hmac.new(m, b"bluebox-task-enc", hashlib.sha256).digest()
    mac_key = hmac.new(m, b"bluebox-task-mac", hashlib.sha256).digest()
    return enc_key, mac_key


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def seal(token: str, payload: bytes, *, kid: str = "oakridge-task", ts: Optional[int] = None,
         nonce: Optional[bytes] = None) -> Dict[str, Any]:
    """生成信封（oakridge 侧逻辑；本函数也用于自检里模拟对端）。"""
    enc_key, mac_key = derive_keys(token)
    nonce_b = nonce if nonce is not None else secrets.token_bytes(12)
    ct, tag = aesgcm.encrypt(enc_key, nonce_b, payload)
    env: Dict[str, Any] = {
        "v": 1,
        "kid": kid,
        "ts": int(ts if ts is not None else time.time()),
        "nonce": base64.b64encode(nonce_b).decode("ascii"),
        "alg": ALG,
        "ct": base64.b64encode(ct).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }
    mac = hmac.new(mac_key, canonical(env).encode("utf-8"), hashlib.sha256).hexdigest()
    env["mac"] = mac
    return env


def unseal(token: str, env: Any, *, max_skew: int = 120, now: Optional[float] = None,
           nonce_cache: Optional[NonceCache] = None) -> bytes:
    """校验并解密信封，返回明文字节；失败抛 EnvelopeError / ReplayError。"""
    if not isinstance(env, dict):
        raise EnvelopeError("信封不是 JSON 对象")
    for k in ("v", "kid", "ts", "nonce", "alg", "ct", "tag", "mac"):
        if k not in env:
            raise EnvelopeError(f"信封缺少字段 {k}")
    if env.get("v") != 1:
        raise EnvelopeError("不支持的信封版本")
    if env.get("alg") != ALG:
        raise EnvelopeError("不支持的加密算法")
    mac = str(env.get("mac") or "")
    body = {k: env[k] for k in ("v", "kid", "ts", "nonce", "alg", "ct", "tag")}
    _, mac_key = derive_keys(token)
    expect = hmac.new(mac_key, canonical(body).encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, expect):
        raise EnvelopeError("信封 MAC 校验失败")

    try:
        ts = int(env.get("ts"))
    except (TypeError, ValueError):
        raise EnvelopeError("ts 非法")
    cur = time.time() if now is None else now
    if abs(cur - ts) > max_skew:
        raise EnvelopeError("信封时间戳超出允许偏差（±%ds）" % max_skew)

    nonce_s = str(env.get("nonce") or "")
    if nonce_cache is not None and not nonce_cache.check_and_add(nonce_s):
        raise ReplayError("nonce 重放")

    try:
        nonce_b = base64.b64decode(nonce_s, validate=True)
        ct = base64.b64decode(str(env.get("ct") or ""), validate=True)
        tag = base64.b64decode(str(env.get("tag") or ""), validate=True)
    except (binascii.Error, ValueError):
        raise EnvelopeError("base64 字段非法")
    if len(nonce_b) != 12 or len(tag) != 16:
        raise EnvelopeError("nonce/tag 长度非法")

    enc_key, _ = derive_keys(token)
    try:
        return aesgcm.decrypt(enc_key, nonce_b, ct, tag)
    except ValueError as e:
        raise EnvelopeError(str(e))
