#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""taskhub/config.py — 任务接受接口配置（taskhub/config.yaml）。"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = PROJECT_ROOT / "taskhub" / "config.yaml"


@dataclass
class TaskHubConfig:
    enabled: bool = True
    # 只绑回环地址。要允许白名单主机访问时，改成 0.0.0.0（或具体网卡地址），
    # 并在 allowed_hosts 里列出允许的来源 IP/CIDR —— 不在名单里的一律 403。
    bind_host: str = "127.0.0.1"
    port: int = 8730
    key_file: str = "keys/oakridge_task.key"
    allowed_hosts: List[str] = field(default_factory=list)
    # 非本机（白名单主机）默认只允许只读任务；写类任务（封禁/白名单/KAPE）需显式放开
    allow_remote_write: bool = False
    max_clock_skew_s: int = 120
    nonce_cache_size: int = 4096
    max_body_bytes: int = 262144
    audit_path: str = "logs/taskhub_audit.jsonl"
    task_log_path: str = "logs/taskhub_tasks.jsonl"
    # None = 允许 handlers.KINDS 里的全部类型；列出子集可再收窄
    allowed_kinds: Optional[List[str]] = None

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "TaskHubConfig":
        raw = raw or {}
        cfg = cls()
        for f in ("enabled", "bind_host", "port", "key_file", "allowed_hosts", "allow_remote_write",
                  "max_clock_skew_s", "nonce_cache_size", "max_body_bytes", "audit_path",
                  "task_log_path", "allowed_kinds"):
            if f in raw and raw[f] is not None:
                setattr(cfg, f, raw[f])
        cfg.enabled = bool(cfg.enabled)
        cfg.port = int(cfg.port)
        cfg.allowed_hosts = [str(h) for h in (cfg.allowed_hosts or [])]
        cfg.allow_remote_write = bool(cfg.allow_remote_write)
        cfg.max_clock_skew_s = int(cfg.max_clock_skew_s)
        cfg.nonce_cache_size = int(cfg.nonce_cache_size)
        cfg.max_body_bytes = int(cfg.max_body_bytes)
        if cfg.allowed_kinds is not None:
            cfg.allowed_kinds = [str(k) for k in cfg.allowed_kinds]
        return cfg

    def resolve(self, p: str) -> Path:
        path = Path(p)
        return path if path.is_absolute() else (PROJECT_ROOT / path)


def load_config(path: Optional[str | Path] = None) -> TaskHubConfig:
    p = Path(path) if path else DEFAULT_CONFIG
    if not p.exists():
        return TaskHubConfig()
    try:
        import yaml
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception:
        return TaskHubConfig()
    return TaskHubConfig.from_dict(raw)


def load_token(cfg: TaskHubConfig) -> str:
    """读取预共享密钥（十六进制串）。缺失或过短直接拒绝启动（fail-closed）。"""
    p = cfg.resolve(cfg.key_file)
    if p.exists():
        tok = p.read_text(encoding="utf-8").strip()
        if len(tok) < 32:
            raise RuntimeError(f"{p} 内容过短（需要至少 32 个十六进制字符）")
        return tok
    env = os.environ.get("BLUEBOX_TASK_KEY", "").strip()
    if len(env) >= 32:
        return env
    raise RuntimeError(
        f"缺少任务接口密钥：{p}（运行 `python -m taskhub.cli init` 生成，或设置环境变量 BLUEBOX_TASK_KEY）"
    )


def ensure_key(cfg: TaskHubConfig, *, force: bool = False) -> str:
    """生成（或读取）预共享密钥文件，返回令牌（hex）。"""
    p = cfg.resolve(cfg.key_file)
    if p.exists() and not force:
        return load_token(cfg)
    p.parent.mkdir(parents=True, exist_ok=True)
    tok = secrets.token_hex(32)
    p.write_text(tok + "\n", encoding="utf-8")
    return tok


DEFAULT_YAML = """# taskhub/config.yaml — bluebox 任务接受接口（oakridge 下发任务用）
enabled: true

# 监听地址：默认只绑本机回环。要接白名单主机时改成 0.0.0.0 并填 allowed_hosts。
bind_host: 127.0.0.1
port: 8730

# 预共享密钥（hex）。本机请求作为 X-Agent-Token；非本机请求作为 AES-256-GCM / HMAC 主密钥。
# 与 oakridge 配置里 bluebox.token 必须一致。
key_file: keys/oakridge_task.key

# 非本机白名单（IP 或 CIDR）。不在名单里的来源一律 403。
allowed_hosts: []
# 非本机（白名单内）默认只允许只读任务；写类任务需显式改为 true
allow_remote_write: false

# 信封时间戳允许偏差（秒）与 nonce 去重表大小
max_clock_skew_s: 120
nonce_cache_size: 4096

max_body_bytes: 262144
audit_path: logs/taskhub_audit.jsonl
task_log_path: logs/taskhub_tasks.jsonl

# 允许的任务类型（null = 全部）；可收窄为子集
allowed_kinds: null
"""
