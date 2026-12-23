#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""integration/mcp/bridge.py — 把外部 MCP 服务器的工具桥接进本 Agent 的只读工具层。

「接入不等于授权」
------------------
连接一个 MCP 服务器后，它的工具清单是**服务端自报**的。如果直接全部暴露给模型，
等于让任意第三方进程给本系统新增能力。因此：

  * `allowed_tools` 默认**为空 → 不暴露任何工具**（默认拒绝）；
  * 只有显式列在 `allowed_tools` 里的工具才会进入工具目录；
  * 暴露名固定为 `mcp__<server>__<tool>`，与本地工具、动作名不会重名；
  * 调用结果归一成 `{"ok": bool, "text": ..., "structured": ...}`，与本地工具同构；
  * `isError=true` 的返回一律变成 `ok=False`（不把远端错误当成功）。

配置写在 `agent/config.yaml`：

    mcp:
      enabled: true
      servers:
        - name: files
          command: ["python", "-m", "my_mcp_server"]
          allowed_tools: [search, read_summary]
          timeout: 10
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from integration.mcp.client import McpError, McpHttpClient, McpStdioClient  # noqa: E402
from integration.mcp.protocol import tool_result_text  # noqa: E402
from security.enterprise_policy import (  # noqa: E402
    check_mcp_servers,
    check_mcp_tool,
    load_policy,
)

__all__ = [
    "McpServerConfig",
    "McpToolBridge",
    "build_bridge",
    "exposed_name",
]

_SAFE_RE = re.compile(r"[^A-Za-z0-9_]")


def exposed_name(server: str, tool: str) -> str:
    """命名空间化：`mcp__<server>__<tool>`，只保留 [A-Za-z0-9_]。"""
    s = _SAFE_RE.sub("_", str(server))[:40] or "srv"
    t = _SAFE_RE.sub("_", str(tool))[:80] or "tool"
    return f"mcp__{s}__{t}"


@dataclass
class McpServerConfig:
    name: str
    transport: str = "stdio"                       # stdio | http
    command: List[str] = field(default_factory=list)
    url: str = ""
    env: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    token_env: str = ""
    cwd: Optional[str] = None
    enabled: bool = True
    allowed_tools: List[str] = field(default_factory=list)
    timeout: float = 10.0

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "McpServerConfig":
        command = raw.get("command") or []
        if isinstance(command, str):
            command = command.split()
        return cls(
            name=str(raw.get("name") or "mcp"),
            transport=str(raw.get("transport") or "stdio"),
            command=[str(c) for c in command],
            url=str(raw.get("url") or ""),
            env={str(k): str(v) for k, v in (raw.get("env") or {}).items()},
            headers={str(k): str(v) for k, v in (raw.get("headers") or {}).items()},
            token_env=str(raw.get("token_env") or ""),
            cwd=(str(raw.get("cwd")) if raw.get("cwd") else None),
            enabled=bool(raw.get("enabled", True)),
            allowed_tools=[str(t) for t in (raw.get("allowed_tools") or [])],
            timeout=float(raw.get("timeout", 10.0)),
        )


class McpToolBridge:
    """管理多个 MCP 服务器连接，并把白名单工具暴露给工具运行时。"""

    def __init__(self, servers: Sequence[McpServerConfig],
                 policy: Optional[Dict[str, Any]] = None) -> None:
        self.servers = list(servers)
        self.policy = policy
        self.clients: Dict[str, Any] = {}
        self.tools: Dict[str, Dict[str, Any]] = {}
        self.errors: List[str] = []

    # ------------------------------------------------------------------ #
    def start(self) -> "McpToolBridge":
        for cfg in self.servers:
            if not cfg.enabled:
                continue
            if not cfg.name:
                self.errors.append("MCP 服务器缺少 name")
                continue
            # 企业白名单：服务器必须在 allowed_servers 内
            if self.policy is not None:
                bad = check_mcp_servers([{"name": cfg.name}], self.policy)
                if bad:
                    self.errors.append(f"{cfg.name}: 不在企业白名单 allowed_servers（拒绝接入）")
                    continue
            try:
                client = self._make_client(cfg)
                client.initialize()
                tools = client.list_tools()
            except Exception as exc:  # noqa: BLE001 — 单个服务器失败不影响其它
                self.errors.append(f"{cfg.name}: {type(exc).__name__}: {exc}")
                try:
                    client.close()  # type: ignore[name-defined]
                except Exception:  # noqa: BLE001
                    pass
                continue
            self.clients[cfg.name] = client
            allow = set(cfg.allowed_tools)
            for t in tools:
                tname = str(t.get("name") or "")
                if not tname or tname not in allow:
                    continue
                if self.policy is not None:
                    reason = check_mcp_tool(cfg.name, tname, self.policy)
                    if reason:
                        self.errors.append(f"{cfg.name}/{tname}: {reason}（不暴露）")
                        continue
                exposed = exposed_name(cfg.name, tname)
                self.tools[exposed] = {
                    "server": cfg.name,
                    "tool": tname,
                    "description": str(t.get("description") or f"MCP tool {tname}"),
                    "schema": t.get("inputSchema") or {"type": "object", "properties": {}},
                }
        return self

    def _make_client(self, cfg: McpServerConfig) -> Any:
        if cfg.transport == "http":
            if not cfg.url:
                raise McpError(f"{cfg.name}: transport=http 但未配置 url")
            return McpHttpClient(cfg.url, headers=cfg.headers,
                                 token_env=cfg.token_env, timeout=cfg.timeout)
        if not cfg.command:
            raise McpError(f"{cfg.name}: transport=stdio 但未配置 command")
        return McpStdioClient(cfg.command, env=cfg.env, cwd=cfg.cwd, timeout=cfg.timeout)

    # ------------------------------------------------------------------ #
    def tool_defs(self) -> List[Dict[str, Any]]:
        """暴露工具的描述（不包含 handler）。"""
        out: List[Dict[str, Any]] = []
        for name, info in sorted(self.tools.items()):
            out.append({
                "name": name,
                "description": f"[MCP:{info['server']}/{info['tool']}] {info['description']}",
                "inputSchema": info["schema"],
                "server": info["server"],
                "tool": info["tool"],
            })
        return out

    def call(self, name: str, args: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        info = self.tools.get(name)
        if info is None:
            return {"ok": False, "reason": f"未暴露的 MCP 工具: {name}"}
        client = self.clients.get(info["server"])
        if client is None:
            return {"ok": False, "reason": f"MCP 服务器 {info['server']} 未连接"}
        try:
            res = client.call_tool(info["tool"], args or {})
        except McpError as exc:
            return {"ok": False, "reason": f"调用 {info['server']}/{info['tool']} 失败: {exc}"}
        text = tool_result_text(res)
        out: Dict[str, Any] = {
            "ok": not bool(res.get("isError")),
            "text": text,
            "tool": info["tool"], "server": info["server"],
        }
        if res.get("structuredContent") is not None:
            out["structured"] = res.get("structuredContent")
        return out

    def describe(self) -> List[Dict[str, Any]]:
        return [{
            "name": cfg.name, "transport": cfg.transport,
            "connected": cfg.name in self.clients,
            "allowed_tools": list(cfg.allowed_tools),
            "exposed": sorted(self.tools.keys()),
        } for cfg in self.servers]

    def close(self) -> None:
        for client in self.clients.values():
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
        self.clients.clear()

    def __enter__(self) -> "McpToolBridge":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ------------------------------------------------------------------ #
    def as_runtime_defs(self) -> List[Any]:
        """转换成 `agent.tool_runtime.ToolDef` 列表（供 ToolRuntime 扩充工具）。"""
        from agent.tool_runtime import ToolDef  # noqa: PLC0415

        defs: List[Any] = []
        for name, info in sorted(self.tools.items()):
            params: Dict[str, str] = {}
            for pname, schema in (info["schema"].get("properties") or {}).items():
                if not isinstance(schema, dict):
                    continue
                typ = schema.get("type", "")
                desc = schema.get("description", "")
                params[str(pname)] = f"{typ} {desc}".strip()

            def _handler(_name: str = name, **kwargs: Any) -> Dict[str, Any]:
                return self.call(_name, kwargs)

            defs.append(ToolDef(
                name=name,
                description=info["description"],
                params=params,
                handler=_handler,
            ))
        return defs


def build_bridge(cfg: Dict[str, Any], policy: Optional[Dict[str, Any]] = None) -> Optional[McpToolBridge]:
    """从 `agent/config.yaml` 的 `mcp:` 段构建桥接。未启用返回 None。

    同时加载 `security/policy.yaml` 做企业白名单校验。
    """
    cfg = cfg or {}
    if not bool(cfg.get("enabled", False)):
        return None
    servers = [McpServerConfig.from_dict(s) for s in (cfg.get("servers") or [])
               if isinstance(s, dict)]
    if not servers:
        return None
    pol = policy if policy is not None else load_policy()
    bridge = McpToolBridge(servers, policy=pol).start()
    return bridge
