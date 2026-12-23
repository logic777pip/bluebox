#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""security/enterprise_policy.py — 企业白名单策略（MCP / 云情报 / 线上 API / 适配器）。

为什么要有它
------------
「白名单 MCP、云情报 API」如果只写在文档里，等于没有：配置一改就能接任意服务器、
把遥测发到任意地址。本模块把这些白名单变成**代码里的硬校验**：

  * MCP 服务器：`mcp.allowed_servers` 为空 → 一个都不允许；
    每个服务器暴露哪些工具由 `mcp.allowed_tools[server]` 决定（未列出 = 不暴露）。
  * 云情报：只允许 `intel.allowed_providers`；不在名单的 provider 在构造时就被过滤掉。
  * 线上 API：`base_url` 的主机必须在 `online_api.allowed_hosts` 内，且默认要求 https
    （防止把「可含脱敏遥测」的数据发到未授权地址）。
  * 适配器链：`adapters.allowed` 之外的名字不进链。

设计原则：**缺配置 / 缺字段 → 按空名单处理（全拒绝）**，测试用显式策略对象。
用法：`python security/enterprise_policy.py --selftest`
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

__all__ = [
    "DEFAULT_POLICY_PATH",
    "default_policy",
    "load_policy",
    "check_mcp_servers",
    "check_mcp_tool",
    "check_intel_providers",
    "filter_intel_providers",
    "check_online_api",
    "check_adapters",
    "policy_summary",
    "selftest",
]

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "policy.yaml"


def default_policy() -> Dict[str, Any]:
    """无策略文件时的保守默认：只允许 mock 情报；MCP 全禁；线上 API 仅常见主机。"""
    return {
        "version": 1,
        "mcp": {"enforce": True, "allowed_servers": [], "allowed_tools": {}},
        "intel": {"enforce": True, "allowed_providers": ["mock"], "allowed_hosts": []},
        "online_api": {
            "enforce": True,
            "allowed_hosts": ["api.deepseek.com", "dashscope.aliyuncs.com", "api.openai.com"],
            "require_https": True,
        },
        "adapters": {
            "enforce": True,
            "allowed": ["sandbox", "soar", "kape", "discovered",
                        "containment_placeholder", "filesystem", "sim"],
        },
    }


def load_policy(path: Optional[Path] = None) -> Dict[str, Any]:
    """加载策略。文件缺失/损坏 → 返回保守默认（不是报错退出，避免阻断主流程）。"""
    p = Path(path) if path else DEFAULT_POLICY_PATH
    base = default_policy()
    if not p.exists():
        return base
    try:
        import yaml  # noqa: PLC0415
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001
        return base
    for section, defaults in base.items():
        if not isinstance(defaults, dict):
            continue
        merged = dict(defaults)
        got = data.get(section)
        if isinstance(got, dict):
            merged.update(got)
        data[section] = merged
    return data


def _section(policy: Dict[str, Any], name: str) -> Dict[str, Any]:
    sec = (policy or {}).get(name)
    return sec if isinstance(sec, dict) else {}


# --------------------------------------------------------------------------- #
#  MCP
# --------------------------------------------------------------------------- #

def check_mcp_servers(servers: Sequence[Dict[str, Any]], policy: Dict[str, Any]) -> List[str]:
    """返回不允许接入的 MCP 服务器名列表。"""
    sec = _section(policy, "mcp")
    if not sec.get("enforce", True):
        return []
    allowed = {str(s) for s in (sec.get("allowed_servers") or [])}
    bad: List[str] = []
    for s in servers or []:
        name = str((s or {}).get("name") or "")
        if not name or name not in allowed:
            bad.append(name or "(空名)")
    return bad


def check_mcp_tool(server: str, tool: str, policy: Dict[str, Any]) -> Optional[str]:
    """返回违规原因；None 表示允许。"""
    sec = _section(policy, "mcp")
    if not sec.get("enforce", True):
        return None
    servers = {str(s) for s in (sec.get("allowed_servers") or [])}
    if server not in servers:
        return f"MCP 服务器 {server!r} 不在白名单 allowed_servers"
    table = sec.get("allowed_tools") or {}
    tools = {str(t) for t in (table.get(server) or [])}
    if tool not in tools:
        return f"工具 {server}/{tool} 不在 allowed_tools[{server}] 白名单"
    return None


# --------------------------------------------------------------------------- #
#  云情报
# --------------------------------------------------------------------------- #

def check_intel_providers(providers: Iterable[str], policy: Dict[str, Any]) -> List[str]:
    sec = _section(policy, "intel")
    if not sec.get("enforce", True):
        return []
    allowed = {str(p) for p in (sec.get("allowed_providers") or [])}
    return [str(p) for p in (providers or []) if str(p) not in allowed]


def filter_intel_providers(providers: Iterable[str], policy: Dict[str, Any]) -> List[str]:
    bad = set(check_intel_providers(providers, policy))
    return [str(p) for p in (providers or []) if str(p) not in bad]


# --------------------------------------------------------------------------- #
#  线上 API
# --------------------------------------------------------------------------- #

def _host_of(url: str) -> str:
    try:
        return (urllib.parse.urlparse(str(url)).hostname or "").lower()
    except Exception:  # noqa: BLE001
        return ""


def check_online_api(base_url: str, policy: Dict[str, Any]) -> Optional[str]:
    """校验线上 API 的 base_url。返回违规原因；None = 允许。"""
    sec = _section(policy, "online_api")
    if not sec.get("enforce", True):
        return None
    url = str(base_url or "").strip()
    if not url:
        return "未配置 base_url"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return f"base_url 协议非法: {url!r}"
    if bool(sec.get("require_https", True)) and parsed.scheme != "https":
        return f"要求 https，收到 {parsed.scheme}://"
    host = (parsed.hostname or "").lower()
    allowed = {str(h).lower() for h in (sec.get("allowed_hosts") or [])}
    if host not in allowed:
        return f"线上 API 主机 {host!r} 不在 allowed_hosts 白名单"
    return None


# --------------------------------------------------------------------------- #
#  适配器链
# --------------------------------------------------------------------------- #

def check_adapters(order: Sequence[str], policy: Dict[str, Any]) -> List[str]:
    sec = _section(policy, "adapters")
    if not sec.get("enforce", True):
        return []
    allowed = {str(a) for a in (sec.get("allowed") or [])}
    return [str(a) for a in (order or []) if str(a) not in allowed]


# --------------------------------------------------------------------------- #
#  摘要 / 自检
# --------------------------------------------------------------------------- #

def policy_summary(policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    p = policy or load_policy()
    return {
        "mcp_servers": list(_section(p, "mcp").get("allowed_servers") or []),
        "mcp_tools": dict(_section(p, "mcp").get("allowed_tools") or {}),
        "intel_providers": list(_section(p, "intel").get("allowed_providers") or []),
        "online_api_hosts": list(_section(p, "online_api").get("allowed_hosts") or []),
        "require_https": bool(_section(p, "online_api").get("require_https", True)),
    }


def selftest() -> List[Tuple[str, bool, str]]:
    out: List[Tuple[str, bool, str]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        out.append((name, bool(ok), detail))

    pol = {
        "mcp": {"enforce": True, "allowed_servers": ["files"],
                "allowed_tools": {"files": ["search"]}},
        "intel": {"enforce": True, "allowed_providers": ["mock", "virustotal"]},
        "online_api": {"enforce": True, "allowed_hosts": ["api.deepseek.com"],
                       "require_https": True},
        "adapters": {"enforce": True, "allowed": ["kape", "sim"]},
    }

    bad = check_mcp_servers([{"name": "files"}, {"name": "evil"}], pol)
    add("mcp: 白名单外服务器被拒", bad == ["evil"], f"bad={bad}")
    add("mcp: 白名单内服务器允许", check_mcp_servers([{"name": "files"}], pol) == [])
    add("mcp: 未列出的工具被拒", check_mcp_tool("files", "exec", pol) is not None,
        str(check_mcp_tool("files", "exec", pol)))
    add("mcp: 白名单内工具允许", check_mcp_tool("files", "search", pol) is None)
    empty = {"mcp": {"enforce": True, "allowed_servers": [], "allowed_tools": {}}}
    add("mcp: 空名单全拒绝（默认拒绝）",
        check_mcp_servers([{"name": "any"}], empty) == ["any"])

    add("intel: 未知 provider 被过滤",
        filter_intel_providers(["mock", "evil_intel", "virustotal"], pol) == ["mock", "virustotal"])
    add("intel: 违规 provider 可列出",
        check_intel_providers(["evil_intel"], pol) == ["evil_intel"])

    add("online_api: 白名单+https 通过",
        check_online_api("https://api.deepseek.com/v1", pol) is None)
    add("online_api: 非白名单主机被拒",
        check_online_api("https://evil.example/v1", pol) is not None)
    add("online_api: http 被拒",
        check_online_api("http://api.deepseek.com/v1", pol) is not None)
    add("online_api: 空 base_url 被拒", check_online_api("", pol) is not None)

    add("adapters: 白名单外适配器被拒",
        check_adapters(["kape", "unknown_adapter"], pol) == ["unknown_adapter"])
    add("adapters: 白名单内通过", check_adapters(["kape", "sim"], pol) == [])

    # 默认策略：MCP 全禁、intel 仅 mock
    d = default_policy()
    add("default: 默认 MCP 全禁", check_mcp_servers([{"name": "x"}], d) == ["x"])
    add("default: 默认仅 mock 情报",
        filter_intel_providers(["mock", "virustotal"], d) == ["mock"])
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="企业白名单策略校验")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--show", action="store_true", help="打印当前生效策略摘要")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if args.show:
        s = policy_summary()
        print(json.dumps(s, ensure_ascii=False, indent=2) if args.json else s)
        return 0
    if args.selftest or not (args.show or args.selftest):
        checks = selftest()
        for name, ok, detail in checks:
            print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))
        failed = sum(1 for _, ok, _ in checks if not ok)
        print(f"\n通过 {len(checks) - failed} / 失败 {failed} / 共 {len(checks)}")
        return 0 if failed == 0 else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
