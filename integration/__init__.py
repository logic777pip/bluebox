#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""integration — 外部集成层：安全工具自动发现、MCP 客户端/服务端、自定义 Agent。

三个子能力：

  1. **已有安全工具的发现与复用**（discovery → catalog → bindings）
     扫描本机已装的反病毒/EDR/IDS/防火墙/取证工具，把语义对得上的能力
     （netsh/iptables/nft/ufw 封禁、taskkill/kill 终止、tshark 抓包 …）
     自动绑定为 `actions/` 的 `discovered` 适配器。
  2. **MCP**（integration/mcp/）
     * client：把外部 MCP 服务器的工具桥接进本 Agent 的只读工具层（白名单 + 只读）
     * server：把本系统的只读工具暴露给外部 Agent（stdio JSON-RPC）
  3. **自定义 Agent**（integration/agents.py）
     通过 command（stdin/stdout JSON）或 http 接入用户自定 Agent，
     支持能力声明、超时、以及"它只能提议哪些动作"的白名单。

运行自检：python -m integration.cli selftest
"""

from __future__ import annotations

from .discovery import (  # noqa: F401
    DetectedTool,
    build_inventory,
    detect_tools,
    discover_inventory,
    load_inventory,
    save_inventory,
)
from .bindings import (  # noqa: F401
    BindingError,
    CommandBinding,
    DiscoveredCommandsAdapter,
    bindings_from_inventory,
    build_argv,
)
from .catalog import (  # noqa: F401
    TOOL_CATALOG,
    ToolSpec,
    bindings_for_action,
    catalog_problems,
    tools_for_platform,
)

__all__ = [
    "DetectedTool", "detect_tools", "discover_inventory", "build_inventory",
    "save_inventory", "load_inventory",
    "TOOL_CATALOG", "ToolSpec", "tools_for_platform", "bindings_for_action",
    "catalog_problems",
    "BindingError", "CommandBinding", "bindings_from_inventory", "build_argv",
    "DiscoveredCommandsAdapter",
]
