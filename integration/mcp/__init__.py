#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""integration.mcp — MCP（Model Context Protocol）客户端 / 服务端 / 桥接。

  * `client.McpStdioClient` / `McpHttpClient`  连接外部 MCP 服务器
  * `server.McpServer` + `ReadOnlyProvider`    把本系统只读工具暴露给外部 Agent
  * `bridge.McpToolBridge`                     白名单过滤后接入本地工具运行时

自检入口：`integration.mcp.selftest_checks()`
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[2]

from .bridge import McpServerConfig, McpToolBridge, build_bridge, exposed_name  # noqa: F401
from .client import McpError, McpHttpClient, McpStdioClient  # noqa: F401
from .protocol import (  # noqa: F401
    MCP_PROTOCOL_VERSION,
    JsonRpcError,
    dumps,
    loads,
    make_request,
    tool_result_text,
    validate_schema,
)
from .server import McpServer, McpTool, ReadOnlyProvider, serve_stdio  # noqa: F401

__all__ = [
    "McpError", "McpStdioClient", "McpHttpClient",
    "McpServer", "McpTool", "ReadOnlyProvider", "serve_stdio",
    "McpServerConfig", "McpToolBridge", "build_bridge", "exposed_name",
    "MCP_PROTOCOL_VERSION", "JsonRpcError", "dumps", "loads", "make_request",
    "validate_schema", "tool_result_text", "selftest_checks",
]


def selftest_checks() -> List[Tuple[str, Callable[[], str]]]:
    """返回 MCP 相关的自检用例（由 integration.selftest 调用）。"""
    import json
    import tempfile
    import sys
    from pathlib import Path

    from security.action_schema import ACTION_SPECS

    checks: List[Tuple[str, Callable[[], str]]] = []

    def add(name: str, fn: Callable[[], str]) -> None:
        checks.append((name, fn))

    def c_protocol() -> str:
        msg = make_request(7, "ping", {"a": 1})
        line = dumps(msg)
        assert "\n" not in line, "stdio 消息必须是单行"
        assert loads(line) == msg
        try:
            loads("{bad json")
        except JsonRpcError as exc:
            assert exc.code == -32700
        else:
            raise AssertionError("非法 JSON 未报 parse error")
        return "单行 JSON 编解码 / 解析错误码正确"
    add("mcp: 协议编解码", c_protocol)

    tmp = Path(tempfile.mkdtemp(prefix="bt-mcp-"))

    def _server(allow_propose: bool = True) -> "McpServer":
        provider = ReadOnlyProvider(allow_propose=allow_propose,
                                    proposals_path=tmp / "proposals.jsonl")
        return McpServer(provider)

    def c_readonly_catalog() -> str:
        srv = _server()
        init = srv.handle_message(make_request(1, "initialize", {}))
        assert init and "result" in init, init
        assert init["result"]["serverInfo"]["name"] == "blue-team-agent"
        tools = srv.handle_message(make_request(2, "tools/list", {}))["result"]["tools"]
        names = {t["name"] for t in tools}
        expect = {"asset_lookup", "port_facts", "list_security_tools", "propose_action"}
        assert expect <= names, f"缺少工具：{expect - names}"
        leaked = {n for n in (names & set(ACTION_SPECS)) if ACTION_SPECS[n].irreversible}
        assert not leaked, f"服务端暴露了不可逆动作：{leaked}"
        for forbidden in ("isolate_host", "block_ip", "kill_process", "only_read_is_allowed"):
            assert forbidden not in names, f"不得暴露 {forbidden}"
        return (f"只读工具目录：{sorted(names)}；未暴露任何不可逆处置动作"
                f"（asset_lookup 为只读动作，与工具同名属合法重合）")
    add("mcp: 服务端只暴露只读工具（不暴露处置动作）", c_readonly_catalog)

    def c_call_asset() -> str:
        srv = _server()
        res = srv.handle_message(make_request(3, "tools/call", {
            "name": "asset_lookup", "arguments": {"asset": "web-01"}}))
        result = res["result"]
        assert not result.get("isError"), result
        text = tool_result_text(result)
        assert "found" in text and "web-01" in text, text
        return "asset_lookup 返回真实台账数据"
    add("mcp: tools/call 返回真实台账数据", c_call_asset)

    def c_schema_validation() -> str:
        srv = _server()
        bad_cases = [
            {"name": "port_facts", "arguments": {"port": "abc"}},
            {"name": "asset_lookup", "arguments": {}},
            {"name": "asset_lookup", "arguments": {"asset": "web-01", "extra": 1}},
            {"name": "port_facts", "arguments": {"port": 70000}},
        ]
        for params in bad_cases:
            res = srv.handle_message(make_request(4, "tools/call", params))
            assert res and "result" in res, res
            assert res["result"].get("isError"), f"应判为参数错误：{params} → {res}"
        return f"{len(bad_cases)} 类非法参数都被 JSON Schema 拒绝"
    add("mcp: 工具参数按 Schema 校验", c_schema_validation)

    def c_unknown() -> str:
        srv = _server()
        res = srv.handle_message(make_request(5, "tools/call",
                                              {"name": "isolate_host", "arguments": {}}))
        assert "error" in res and res["error"]["code"] == -32602, res
        res2 = srv.handle_message(make_request(6, "evil/method", {}))
        assert res2["error"]["code"] == -32601, res2
        return "未知工具 → -32602；未知方法 → -32601"
    add("mcp: 未知工具/方法返回正确错误码", c_unknown)

    def c_propose_only() -> str:
        prop = tmp / "proposals.jsonl"
        if prop.exists():
            prop.unlink()
        srv = _server(allow_propose=True)
        res = srv.handle_message(make_request(7, "tools/call", {
            "name": "propose_action",
            "arguments": {"action": "isolate_host", "args": {"host_id": "web-01"}}}))
        result = res["result"]
        assert not result.get("isError"), result
        sc = result.get("structuredContent") or {}
        assert sc.get("executed") is False, sc
        assert prop.exists()
        rec = json.loads(prop.read_text(encoding="utf-8").splitlines()[-1])
        assert rec["action"] == "isolate_host" and rec["executed"] is False

        bad = srv.handle_message(make_request(8, "tools/call", {
            "name": "propose_action", "arguments": {"action": "rm_rf", "args": {}}}))
        assert bad["result"].get("isError"), "非法动作应被拒绝"
        assert len(prop.read_text(encoding="utf-8").splitlines()) == 1, "被拒提案不应落盘"
        return "propose_action 只校验+登记（executed=false），非法动作被 R3 拒绝"
    add("mcp: propose_action 只登记不执行", c_propose_only)

    def c_stdio_roundtrip() -> str:
        cmd = [sys.executable, "-m", "integration.mcp.server", "--stdio", "--no-propose"]
        client = McpStdioClient(cmd, cwd=str(PROJECT_ROOT), timeout=20)
        try:
            client.start()
            info = client.initialize()
            assert info.get("protocolVersion"), info
            tools = client.list_tools()
            names = {t["name"] for t in tools}
            assert "asset_lookup" in names, names
            assert "propose_action" not in names, "--no-propose 应生效"
            text = client.call_tool_text("asset_lookup", {"asset": "web-01"})
            assert "web-01" in text, text
            res = client.list_resources()
            assert any(r.get("uri") == "blue-team://inventory/assets" for r in res), res
        finally:
            client.close()
        return "stdio 客户端 ↔ 服务端：initialize / tools/list / tools/call / resources 全通"
    add("mcp: stdio 客户端↔服务端往返", c_stdio_roundtrip)

    def c_bridge_allowlist() -> str:
        cmd = [sys.executable, "-m", "integration.mcp.server", "--stdio", "--no-propose"]
        cfg = McpServerConfig(name="bt", command=cmd, cwd=str(PROJECT_ROOT),
                              allowed_tools=["asset_lookup", "port_facts"], timeout=20)
        bridge = McpToolBridge([cfg]).start()
        try:
            assert not bridge.errors, bridge.errors
            defs = bridge.tool_defs()
            names = {d["name"] for d in defs}
            assert names == {"mcp__bt__asset_lookup", "mcp__bt__port_facts"}, names
            res = bridge.call("mcp__bt__asset_lookup", {"asset": "web-01"})
            assert res.get("ok") and "web-01" in res.get("text", ""), res
            bad = bridge.call("mcp__bt__port_facts", {"port": "not-int"})
            assert bad.get("ok") is False, f"isError 应映射为 ok=False：{bad}"
            denied = bridge.call("mcp__bt__list_security_tools", {})
            assert denied.get("ok") is False and "未暴露" in denied.get("reason", ""), denied
            runtime_defs = bridge.as_runtime_defs()
            assert {d.name for d in runtime_defs} == names
        finally:
            bridge.close()
        return "桥接只暴露白名单工具；isError→ok=False；未暴露工具拒绝调用"
    add("mcp: 桥接白名单（默认拒绝 + 错误映射）", c_bridge_allowlist)

    def c_bridge_default_deny() -> str:
        cmd = [sys.executable, "-m", "integration.mcp.server", "--stdio", "--no-propose"]
        cfg = McpServerConfig(name="bt2", command=cmd, cwd=str(PROJECT_ROOT),
                              allowed_tools=[], timeout=20)   # 空 = 不暴露
        bridge = McpToolBridge([cfg]).start()
        try:
            assert bridge.tool_defs() == [], "allowed_tools 为空时不得暴露任何工具"
        finally:
            bridge.close()
        return "allowed_tools 为空 → 一个工具也不暴露（默认拒绝）"
    add("mcp: allowed_tools 为空时不暴露任何工具", c_bridge_default_deny)

    return checks
