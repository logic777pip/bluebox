#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""taskhub/auth.py — 请求来源判定与鉴权（纯函数，便于自检与单测）。

规则：
    1. 来源是回环地址 → 本机模式：校验 `X-Agent-Token`（常量时间比较）。
    2. 来源在白名单 allowed_hosts（IP / CIDR） → 非本机模式：必须带加密信封
       （`X-Agent-Envelope: 1`，body 为信封 JSON），校验 MAC / 时间戳 / nonce / 解密。
    3. 其余来源 → 拒绝（403）。
"""

from __future__ import annotations

import ipaddress
import json
import secrets
from dataclasses import dataclass
from typing import Any, Dict, Optional

from .config import TaskHubConfig
from .envelope import EnvelopeError, NonceCache, ReplayError, unseal

__all__ = ["AuthResult", "classify_peer", "authenticate"]


@dataclass
class AuthResult:
    ok: bool
    mode: str                      # "local" | "remote-encrypted" | "denied"
    payload: Optional[Dict[str, Any]] = None
    reason: str = ""


def _norm_ip(peer: str):
    ip = ipaddress.ip_address(peer)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def classify_peer(peer: str, allowed_hosts) -> str:
    """返回 "local" / "whitelisted" / "denied"。"""
    try:
        ip = _norm_ip(peer)
    except ValueError:
        return "denied"
    if ip.is_loopback:
        return "local"
    for entry in allowed_hosts or []:
        try:
            net = ipaddress.ip_network(str(entry).strip(), strict=False)
        except ValueError:
            continue
        if ip.version == net.version and ip in net:
            return "whitelisted"
    return "denied"


def authenticate(
    cfg: TaskHubConfig,
    token: str,
    peer: str,
    headers: Dict[str, str],
    raw_body: bytes,
    nonce_cache: Optional[NonceCache] = None,
    *,
    now: Optional[float] = None,
) -> AuthResult:
    """根据来源与请求头/请求体给出来源模式并解码出业务 JSON。"""
    headers = {str(k).lower(): v for k, v in (headers or {}).items()}
    cls = classify_peer(peer, cfg.allowed_hosts)

    if cls == "local":
        given = str(headers.get("x-agent-token") or "")
        if not given or not secrets.compare_digest(given, token):
            return AuthResult(False, "denied", reason="invalid_or_missing_token")
        payload = _parse_json(raw_body)
        if payload is None:
            return AuthResult(False, "denied", reason="body_not_json_object")
        return AuthResult(True, "local", payload)

    if cls == "whitelisted":
        if str(headers.get("x-agent-envelope") or "") != "1":
            return AuthResult(False, "denied", reason="remote_requires_encrypted_envelope")
        try:
            env = json.loads(raw_body.decode("utf-8"))
        except Exception:
            return AuthResult(False, "denied", reason="envelope_not_json")
        try:
            plain = unseal(token, env, max_skew=cfg.max_clock_skew_s, now=now, nonce_cache=nonce_cache)
        except ReplayError as e:
            return AuthResult(False, "denied", reason=f"replay:{e}")
        except EnvelopeError as e:
            return AuthResult(False, "denied", reason=f"envelope:{e}")
        payload = _parse_json(plain)
        if payload is None:
            return AuthResult(False, "denied", reason="payload_not_json_object")
        return AuthResult(True, "remote-encrypted", payload)

    return AuthResult(False, "denied", reason="peer_not_allowed")


def _parse_json(raw: bytes) -> Optional[Dict[str, Any]]:
    if not raw:
        return {}
    try:
        v = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    return v if isinstance(v, dict) else None
