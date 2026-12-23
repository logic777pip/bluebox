#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""integration/mcp/server.py — MCP 服务端：把本系统的**只读能力**暴露给外部 Agent。

设计约束（很重要）
------------------
* **只暴露只读工具**：资产台账、端口事实、知识库检索、情报富化、安全工具清单。
  外部 Agent **不能**通过 MCP 执行任何处置动作（隔离/封禁/杀进程 …）。
* `propose_action` 是唯一的「动作相关」工具，但它**只校验、只记录、不执行**：
  返回 `executed: false`，并写入 `logs/mcp_proposals.jsonl`。
  真正执行必须在本地经 ActionExecutor（R3 + PDCERF + R5）。
* stdout 是协议通道：所有日志只写 stderr，绝不 print 到 stdout。
* 所有工具参数都按 JSON Schema 校验后才进入处理器。

运行：
    python -m integration.mcp.server --stdio
    python -m integration.mcp.server --stdio --no-propose
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, TextIO

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from integration.mcp.protocol import (  # noqa: E402
    ERROR_INTERNAL,
    ERROR_INVALID_PARAMS,
    ERROR_INVALID_REQUEST,
    ERROR_METHOD_NOT_FOUND,
    MCP_PROTOCOL_VERSION,
    JsonRpcError,
    dumps,
    loads,
    make_error,
    make_response,
    validate_schema,
)
from integration.discovery import load_inventory, inventory_summary  # noqa: E402
from security.action_schema import SchemaError, validate_action  # noqa: E402
from security.asset_inventory import default_inventory  # noqa: E402
from security.sanitize import mask_text  # noqa: E402

__all__ = [
    "McpTool",
    "ReadOnlyProvider",
    "McpServer",
    "serve_stdio",
    "main",
]

SERVER_NAME = "blue-team-agent"
SERVER_VERSION = "1.0.0"


@dataclass
class McpTool:
    name: str
    description: str
    input_schema: Dict[str, Any]
    handler: Callable[[Dict[str, Any]], Dict[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "description": self.description,
                "inputSchema": self.input_schema}


class ReadOnlyProvider:
    """只读工具提供者（服务端业务全部在这里，且**全部不改变系统状态**）。"""

    def __init__(
        self,
        *,
        inventory: Any = None,
        retriever: Any = None,
        intel_enabled: bool = False,
        intel_providers: tuple = ("mock",),
        allow_propose: bool = True,
        proposals_path: Optional[Path] = None,
        tools_inventory_path: Optional[Path] = None,
    ) -> None:
        self.inventory = inventory if inventory is not None else default_inventory()
        self.retriever = retriever
        self.intel_enabled = bool(intel_enabled)
        self.intel_providers = list(intel_providers)
        self.allow_propose = bool(allow_propose)
        self.proposals_path = Path(proposals_path) if proposals_path else (
            PROJECT_ROOT / "logs" / "mcp_proposals.jsonl")
        self.tools_inventory_path = tools_inventory_path
        self._tools: Dict[str, McpTool] = {}
        self._build()

    # -- 工具定义 -- #
    def _build(self) -> None:
        def add(name: str, desc: str, props: Dict[str, Any], required: List[str],
                handler: Callable[[Dict[str, Any]], Dict[str, Any]]) -> None:
            schema = {"type": "object", "properties": props,
                      "required": required, "additionalProperties": False}
            self._tools[name] = McpTool(name, desc, schema, handler)

        add("asset_lookup",
            "查询资产台账：主机/IP/进程名/端口号的经济归属、责任人与关键性",
            {"asset": {"type": "string", "minLength": 1, "maxLength": 256}},
            ["asset"], self._t_asset_lookup)
        add("port_facts",
            "查询某端口是否为标准端口及其服务名",
            {"port": {"type": "integer", "minimum": 1, "maximum": 65535}},
            ["port"], self._t_port_facts)
        add("list_security_tools",
            "列出本机已发现的安全工具（防火墙/EDR/IDS/取证工具）及其可绑定的 PDCERF 动作",
            {}, [], self._t_list_tools)

        if self.retriever is not None:
            add("kb_search", "在蓝队知识库中检索判据/处置流程，返回带出处的片段",
                {"query": {"type": "string", "minLength": 1, "maxLength": 500}},
                ["query"], self._t_kb_search)
        if self.intel_enabled:
            add("intel_lookup", "对 IOC（IP/域名/哈希）做威胁情报富化",
                {"indicator": {"type": "string", "minLength": 2, "maxLength": 512}},
                ["indicator"], self._t_intel_lookup)
        if self.allow_propose:
            add("propose_action",
                "校验一个候选处置动作并登记为**提案**（不执行）。"
                "返回 executed=false；真正执行需在本地经 R3+PDCERF+R5 两阶段确认。",
                {"action": {"type": "string", "minLength": 1, "maxLength": 64},
                 "args": {"type": "object"},
                 "rationale": {"type": "string", "maxLength": 500}},
                ["action", "args"], self._t_propose_action)

    # -- 只读实现 -- #
    def _t_asset_lookup(self, args: Dict[str, Any]) -> Dict[str, Any]:
        res = self.inventory.lookup(str(args.get("asset", "")))
        return {"ok": True, "structured": res,
                "text": json.dumps(res, ensure_ascii=False)}

    def _t_port_facts(self, args: Dict[str, Any]) -> Dict[str, Any]:
        port = int(args["port"])
        note = self.inventory.port_note(port)
        well_known = str(port) in getattr(self.inventory, "well_known_ports", {})
        res = {"port": port, "note": note, "well_known": well_known}
        return {"ok": True, "structured": res, "text": json.dumps(res, ensure_ascii=False)}

    def _t_list_tools(self, args: Dict[str, Any]) -> Dict[str, Any]:
        inv = load_inventory(self.tools_inventory_path)
        if not inv:
            return {"ok": True, "structured": {"count": 0, "tools": []},
                    "text": "尚未发现安全工具（本机未运行过 integration.cli discover）"}
        return {"ok": True, "structured": inv, "text": inventory_summary(inv)}

    def _t_kb_search(self, args: Dict[str, Any]) -> Dict[str, Any]:
        try:
            ctx = self.retriever.build_context(str(args["query"]), 5)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "text": f"检索失败: {mask_text(str(exc))}"}
        res = {"citations": list(ctx.citations()), "text": (ctx.text or "")[:1500]}
        return {"ok": True, "structured": res, "text": res["text"] or "(无结果)"}

    def _t_intel_lookup(self, args: Dict[str, Any]) -> Dict[str, Any]:
        try:
            from intel.enrich import enrich  # noqa: PLC0415
            ictx = enrich([str(args["indicator"])], self.intel_providers, max_iocs=1)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "text": f"情报检索失败: {mask_text(str(exc))}"}
        recs = [r.to_dict() for r in ictx.records]
        return {"ok": True, "structured": {"records": recs},
                "text": (ictx.text or "")[:800]}

    def _t_propose_action(self, args: Dict[str, Any]) -> Dict[str, Any]:
        raw = {"action": args.get("action"), "args": args.get("args") or {},
               "rationale": args.get("rationale", "")}
        try:
            act = validate_action(raw)
        except SchemaError as exc:
            return {"ok": False, "text": f"提案被 R3 白名单拒绝: {exc}",
                    "structured": {"executed": False, "rejected": True, "reason": str(exc)}}

        record = {
            "ts": time.time(), "source": "mcp", "action": act.name, "args": act.args,
            "irreversible": act.irreversible, "rationale": act.rationale,
            "executed": False,
        }
        self.proposals_path.parent.mkdir(parents=True, exist_ok=True)
        with self.proposals_path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        text = (f"已登记提案：{act.name}（不可逆={act.irreversible}）。"
                f"⚠ 未执行。执行必须由本地 ActionExecutor 经 PDCERF 前置 + "
                f"两阶段确认后完成。")
        return {"ok": True, "text": text,
                "structured": {"executed": False, "action": act.name, "args": act.args,
                               "irreversible": act.irreversible}}

    # -- 对外接口 -- #
    def tools(self) -> List[McpTool]:
        return list(self._tools.values())

    def call(self, name: str, args: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """返回 MCP tools/call 结果结构。未知工具抛 JsonRpcError。"""
        tool = self._tools.get(name)
        if tool is None:
            raise JsonRpcError(ERROR_INVALID_PARAMS,
                               f"Unknown tool: {name}",
                               {"available": sorted(self._tools)})
        arguments = args if isinstance(args, dict) else {}
        errs = validate_schema(tool.input_schema, arguments, "arguments")
        if errs:
            return {"content": [{"type": "text", "text": "参数校验失败: " + "；".join(errs)}],
                    "isError": True}
        try:
            out = tool.handler(arguments)
        except Exception as exc:  # noqa: BLE001 — 工具异常必须变成可读结果
            return {"content": [{"type": "text",
                                 "text": f"工具执行异常: {type(exc).__name__}: {mask_text(str(exc))}"}],
                    "isError": True}
        text = str(out.get("text", ""))
        result: Dict[str, Any] = {
            "content": [{"type": "text", "text": text or "(无输出)"}],
            "isError": not bool(out.get("ok", True)),
        }
        if out.get("structured") is not None:
            result["structuredContent"] = out["structured"]
        return result

    # -- 资源 -- #
    def resources(self) -> List[Dict[str, Any]]:
        res = [
            {"uri": "blue-team://inventory/assets", "name": "资产台账",
             "description": "关键资产、业务进程、标准端口表", "mimeType": "application/json"},
            {"uri": "blue-team://inventory/security-tools", "name": "本机安全工具清单",
             "description": "自动发现得到的已安装安全工具及可绑定动作", "mimeType": "application/json"},
        ]
        return res

    def read_resource(self, uri: str) -> Dict[str, Any]:
        if uri == "blue-team://inventory/assets":
            payload = asdict(self.inventory)
            payload.pop("notes", None)
            return {"contents": [{"uri": uri, "mimeType": "application/json",
                                  "text": json.dumps(payload, ensure_ascii=False, indent=2)}]}
        if uri == "blue-team://inventory/security-tools":
            inv = load_inventory(self.tools_inventory_path) or {"tools": [], "count": 0}
            return {"contents": [{"uri": uri, "mimeType": "application/json",
                                  "text": json.dumps(inv, ensure_ascii=False, indent=2)}]}
        raise JsonRpcError(ERROR_INVALID_PARAMS, f"Unknown resource: {uri}")


class McpServer:
    """MCP 消息分发器（纯函数式：输入一条消息，输出一条响应或 None）。"""

    def __init__(self, provider: ReadOnlyProvider, *,
                 name: str = SERVER_NAME, version: str = SERVER_VERSION) -> None:
        self.provider = provider
        self.name = name
        self.version = version

    # ------------------------------------------------------------------ #
    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            rid = msg.get("id") if isinstance(msg, dict) else None
            return make_error(rid, ERROR_INVALID_REQUEST, "jsonrpc 必须为 2.0")

        method = msg.get("method")
        rid = msg.get("id", None)
        is_notification = "id" not in msg

        if not isinstance(method, str):
            # 客户端发来的响应（例如对服务端请求的应答）：本服务端不发起请求，忽略
            return None

        try:
            result = self._dispatch(method, msg.get("params") or {})
        except JsonRpcError as exc:
            return None if is_notification else make_error(rid, exc.code, exc.message, exc.data)
        except Exception as exc:  # noqa: BLE001
            return None if is_notification else make_error(
                rid, ERROR_INTERNAL, f"内部错误: {mask_text(str(exc))}")

        if is_notification or result is _NO_RESPONSE:
            return None
        return make_response(rid, result)

    # ------------------------------------------------------------------ #
    def _dispatch(self, method: str, params: Dict[str, Any]) -> Any:
        if method == "initialize":
            return {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": {"name": self.name, "version": self.version},
            }
        if method in ("notifications/initialized", "notifications/cancelled"):
            return _NO_RESPONSE
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": [t.to_dict() for t in self.provider.tools()]}
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not name:
                raise JsonRpcError(ERROR_INVALID_PARAMS, "tools/call 缺少 name")
            arguments = params.get("arguments")
            if arguments is not None and not isinstance(arguments, dict):
                raise JsonRpcError(ERROR_INVALID_PARAMS, "arguments 必须是对象")
            return self.provider.call(name, arguments or {})
        if method == "resources/list":
            return {"resources": self.provider.resources()}
        if method == "resources/read":
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri:
                raise JsonRpcError(ERROR_INVALID_PARAMS, "resources/read 缺少 uri")
            return self.provider.read_resource(uri)
        if method == "prompts/list":
            return {"prompts": []}
        raise JsonRpcError(ERROR_METHOD_NOT_FOUND, f"Method not found: {method}")


class _NoResponse:
    pass


_NO_RESPONSE = _NoResponse()


def serve_stdio(server: McpServer, stdin: Optional[TextIO] = None,
                stdout: Optional[TextIO] = None) -> int:
    """stdio 主循环：一行一条 JSON-RPC。"""
    inp = stdin or sys.stdin
    out = stdout or sys.stdout
    for raw in inp:
        if raw is None:
            break
        try:
            msg = loads(raw)
        except JsonRpcError as exc:
            out.write(dumps(make_error(None, exc.code, exc.message)) + "\n")
            out.flush()
            continue
        if msg is None:
            continue
        resp = server.handle_message(msg)
        if resp is not None:
            out.write(dumps(resp) + "\n")
            out.flush()
    return 0


def build_server(*, allow_propose: bool = True, intel: bool = False,
                 kb: bool = False) -> McpServer:
    retriever = None
    if kb:
        try:
            from rag.retrieve import Retriever  # noqa: PLC0415
            retriever = Retriever(config_path=PROJECT_ROOT / "rag" / "config.yaml")
        except Exception as exc:  # noqa: BLE001
            print(f"[mcp] 知识库不可用，跳过 kb_search: {exc}", file=sys.stderr)
            retriever = None
    provider = ReadOnlyProvider(retriever=retriever, intel_enabled=intel,
                                allow_propose=allow_propose)
    return McpServer(provider)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="blue-team-agent MCP 服务端（只读工具）")
    ap.add_argument("--stdio", action="store_true", help="stdio 传输（默认）")
    ap.add_argument("--no-propose", action="store_true", help="不暴露 propose_action")
    ap.add_argument("--intel", action="store_true", help="启用 intel_lookup 工具")
    ap.add_argument("--kb", action="store_true", help="启用 kb_search 工具（需知识库）")
    args = ap.parse_args(argv)

    server = build_server(allow_propose=not args.no_propose, intel=args.intel, kb=args.kb)
    return serve_stdio(server)


if __name__ == "__main__":
    raise SystemExit(main())
