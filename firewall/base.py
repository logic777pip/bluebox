#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""firewall/base.py — 防火墙**抽象接口** + 后端注册表。

设计目标：**接口方案、模块化接入**。
  * 上层（`firewall.manager.BlockManager`、`actions` 的 firewall 适配器）只依赖本文件的
    `FirewallBackend` 抽象，不 import 任何厂商实现；
  * 具体实现放 `firewall/backends/`，用 `@register("名字")` 自注册；
  * `firewall/config.yaml: backend: netsh|iptables|nftables|ufw|http_api|plan`
    选后端；要加新防火墙只需写一个新后端文件并注册 —— 不改上面的任何一行。

后端契约（必须如实汇报，不许假装成功）：
  * `health()`  —— (是否可用, 说明)。缺权限/缺二进制/连不上 → False。
  * `add(spec)` —— 下一条阻断规则；返回 BlockResult(ok, handle, detail)。
                    handle 是「后端自己的句柄」（netsh 规则名 / iptables 规则描述…），
                    remove(handle) 要能凭它撤销。
  * `remove(handle)` —— 撤销。
  * `list_rules()` —— 可选，返回后端里现存的、由我们下的规则。
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

__all__ = [
    "BlockSpec", "BlockResult", "FirewallBackend", "register", "make_backend",
    "available_backends", "validate_spec", "rule_name", "RULE_PREFIX",
    "run_cmd", "is_admin", "encode_spec_handle", "decode_spec_handle",
]


def run_cmd(argv: List[str], timeout: float = 20.0) -> Tuple[int, str]:
    """跑一条命令（shell=False），返回 (rc, 合并输出)。永不抛异常。"""
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout, errors="replace")
        return int(p.returncode), ((p.stdout or "") + (p.stderr or "")).strip()
    except FileNotFoundError:
        return 127, f"命令不存在: {argv[0]}"
    except Exception as exc:  # noqa: BLE001
        return 1, f"{type(exc).__name__}: {exc}"


def is_admin() -> bool:
    """是否具备改防火墙的权限（Windows: Administrators；POSIX: root）。"""
    try:
        if os.name == "nt":
            import ctypes  # noqa: PLC0415
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:  # noqa: BLE001
        return False

RULE_PREFIX = "BT-Block"

#: 允许的取值
DIRECTIONS = ("outbound", "inbound", "both")
PROTOS = ("any", "tcp", "udp")

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._\-]")


@dataclass
class BlockSpec:
    """一条封禁意图（与具体防火墙无关的中性描述）。"""

    ip: str = ""
    direction: str = "outbound"      # outbound | inbound | both
    port: int = 0                    # 0 = 任意端口
    proto: str = "any"               # any | tcp | udp
    domain: str = ""
    ttl_seconds: int = 0             # 0 = 由 BlockManager 决定默认 TTL
    reason: str = ""
    ref: str = ""                    # 关联案例/检测 id
    source: str = "local"            # local | p2p | agent | manual

    # -- 规范化 -- #
    def normalized(self) -> "BlockSpec":
        return BlockSpec(
            ip=str(self.ip or "").strip(),
            direction=(self.direction or "outbound").strip().lower(),
            port=int(self.port or 0),
            proto=(self.proto or "any").strip().lower(),
            domain=str(self.domain or "").strip().lower().strip("."),
            ttl_seconds=int(self.ttl_seconds or 0),
            reason=str(self.reason or ""),
            ref=str(self.ref or ""),
            source=str(self.source or "local"),
        )

    def key(self) -> str:
        """规范化后的唯一键（不含 TTL/原因等易变字段）。"""
        n = self.normalized()
        if n.ip:
            return f"ip:{n.ip}|{n.direction}|{n.proto}|{n.port}"
        return f"domain:{n.domain}|{n.direction}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip, "direction": self.direction, "port": self.port,
            "proto": self.proto, "domain": self.domain, "ttl_seconds": self.ttl_seconds,
            "reason": self.reason, "ref": self.ref, "source": self.source,
        }


@dataclass
class BlockResult:
    ok: bool
    action: str = ""          # add / remove
    backend: str = ""
    handle: str = ""
    detail: str = ""
    dry_run: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "action": self.action, "backend": self.backend,
                "handle": self.handle, "detail": self.detail, "dry_run": self.dry_run}


def validate_spec(spec: BlockSpec) -> BlockSpec:
    """校验并规范化；不合法抛 ValueError（上层必须 fail-closed）。"""
    n = spec.normalized()
    if not n.ip and not n.domain:
        raise ValueError("BlockSpec 需要 ip 或 domain")
    if n.ip:
        try:
            ip = ipaddress.ip_address(n.ip)
        except ValueError as exc:
            raise ValueError(f"不是合法 IP: {n.ip!r}") from exc
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            raise ValueError(f"拒绝封禁 {n.ip}（回环/未指定/组播地址）")
        n.ip = str(ip)
    else:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.\-]{1,252}", n.domain):
            raise ValueError(f"不是合法域名: {n.domain!r}")
    if n.direction not in DIRECTIONS:
        raise ValueError(f"direction 只能是 {DIRECTIONS}，收到 {n.direction!r}")
    if n.proto not in PROTOS:
        raise ValueError(f"proto 只能是 {PROTOS}，收到 {n.proto!r}")
    if not (0 <= n.port <= 65535):
        raise ValueError(f"port 越界: {n.port}")
    if n.port and n.proto == "any":
        n.proto = "tcp"      # 带端口却没说协议时按 TCP 处理（最常见）
    if n.ttl_seconds < 0:
        raise ValueError("ttl_seconds 不能为负")
    return n


def rule_name(spec: BlockSpec) -> str:
    """稳定的规则名（用于后端句柄/回收）：BT-Block-<ip 或 domain>。"""
    n = spec.normalized()
    tag = n.ip if n.ip else n.domain
    tag = _SAFE_NAME_RE.sub("_", tag)
    if n.port:
        tag = f"{tag}_p{n.port}"
    return f"{RULE_PREFIX}-{tag}"[:60]


def encode_spec_handle(spec: BlockSpec) -> str:
    """把 spec 编成一个可逆的 handle（iptables/ufw/nft 这类「要靠参数删」的后端用）。"""
    n = spec.normalized()
    return f"{n.direction}|{n.ip}|{n.proto}|{n.port}"


def decode_spec_handle(handle: str) -> BlockSpec:
    parts = str(handle or "").split("|")
    if len(parts) != 4:
        raise ValueError(f"无法解析 handle: {handle!r}")
    d, ip, proto, port = parts
    return BlockSpec(ip=ip, direction=d or "outbound", proto=proto or "any",
                     port=int(port or 0))


class FirewallBackend(ABC):
    """防火墙后端抽象。"""

    name: str = "base"
    real_effects: bool = True          # False = 只记录意图（plan 后端）

    def __init__(self, cfg: Optional[Dict[str, Any]] = None) -> None:
        self.cfg: Dict[str, Any] = dict(cfg or {})

    # ---- 必须实现 ---- #
    @abstractmethod
    def health(self) -> Tuple[bool, str]:
        """(可用, 说明)。缺权限/缺二进制/不可达 → False。"""

    @abstractmethod
    def add(self, spec: BlockSpec) -> BlockResult:
        """下阻断规则。"""

    @abstractmethod
    def remove(self, handle: str) -> BlockResult:
        """凭 handle 撤销。"""

    # ---- 可选 ---- #
    def capabilities(self) -> Set[str]:
        return {"block_ip"}

    def list_rules(self) -> List[Dict[str, Any]]:
        return []

    def describe(self) -> Dict[str, Any]:
        ok, why = self.health()
        return {"name": self.name, "healthy": ok, "health_detail": why,
                "real_effects": self.real_effects,
                "capabilities": sorted(self.capabilities())}


# --------------------------------------------------------------------------- #
#  注册表
# --------------------------------------------------------------------------- #

_REGISTRY: Dict[str, Callable[..., FirewallBackend]] = {}


def register(name: str):
    """装饰器：把后端类注册到 `name`。"""
    def deco(cls: Any) -> Any:
        _REGISTRY[name] = cls
        return cls
    return deco


def available_backends() -> List[str]:
    return sorted(_REGISTRY)


def make_backend(name: str, cfg: Optional[Dict[str, Any]] = None) -> FirewallBackend:
    """按名字实例化后端（未知名字 → ValueError）。"""
    key = (name or "").strip().lower()
    if key not in _REGISTRY:
        raise ValueError(f"未知防火墙后端 {name!r}；可用：{available_backends()}")
    return _REGISTRY[key](cfg or {})
