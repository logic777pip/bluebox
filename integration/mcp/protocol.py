#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""integration/mcp/protocol.py — MCP 协议所需的 JSON-RPC 2.0 原语。

MCP（Model Context Protocol）的消息体就是 JSON-RPC 2.0：
stdio 传输时**一行一条 JSON**（不允许内嵌换行）。

这里只做纯函数：构造 / 序列化 / 解析 / 轻量 JSON-Schema 校验。
不做传输、不做业务，便于客户端、服务端、自检共用同一套编码规则。
"""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Optional, Tuple

__all__ = [
    "JSONRPC_VERSION",
    "MCP_PROTOCOL_VERSION",
    "ERROR_PARSE",
    "ERROR_INVALID_REQUEST",
    "ERROR_METHOD_NOT_FOUND",
    "ERROR_INVALID_PARAMS",
    "ERROR_INTERNAL",
    "JsonRpcError",
    "make_request",
    "make_notification",
    "make_response",
    "make_error",
    "dumps",
    "loads",
    "validate_schema",
    "tool_result_text",
]

JSONRPC_VERSION = "2.0"
MCP_PROTOCOL_VERSION = "2024-11-05"

ERROR_PARSE = -32700
ERROR_INVALID_REQUEST = -32600
ERROR_METHOD_NOT_FOUND = -32601
ERROR_INVALID_PARAMS = -32602
ERROR_INTERNAL = -32603


class JsonRpcError(Exception):
    """协议级错误。"""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data

    def to_dict(self) -> Dict[str, Any]:
        err: Dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data is not None:
            err["data"] = self.data
        return err


# --------------------------------------------------------------------------- #
#  构造
# --------------------------------------------------------------------------- #

def make_request(rid: Any, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    msg: Dict[str, Any] = {"jsonrpc": JSONRPC_VERSION, "id": rid, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def make_notification(method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    msg: Dict[str, Any] = {"jsonrpc": JSONRPC_VERSION, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def make_response(rid: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": rid, "result": result}


def make_error(rid: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": JSONRPC_VERSION, "id": rid, "error": err}


# --------------------------------------------------------------------------- #
#  序列化
# --------------------------------------------------------------------------- #

def dumps(msg: Dict[str, Any]) -> str:
    """序列化为**单行** JSON（stdio 传输要求一条消息一行）。"""
    return json.dumps(msg, ensure_ascii=False, separators=(",", ":"))


def loads(line: str) -> Optional[Dict[str, Any]]:
    """解析一行；空行返回 None；非法 JSON 抛 JsonRpcError(parse)。"""
    text = (line or "").strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise JsonRpcError(ERROR_PARSE, f"JSON 解析失败: {exc}") from exc
    if isinstance(obj, list):                     # JSON-RPC 批处理：取第一条对象
        if not obj:
            raise JsonRpcError(ERROR_INVALID_REQUEST, "空批处理")
        obj = obj[0]
    if not isinstance(obj, dict):
        raise JsonRpcError(ERROR_INVALID_REQUEST, "消息必须是 JSON 对象")
    return obj


# --------------------------------------------------------------------------- #
#  JSON Schema 的轻量校验（只覆盖 MCP 工具 inputSchema 常用子集）
# --------------------------------------------------------------------------- #

_TYPE_MAP = {
    "string": str, "integer": int, "number": (int, float),
    "boolean": bool, "object": dict, "array": list,
}


def validate_schema(schema: Optional[Dict[str, Any]], value: Any, path: str = "args") -> List[str]:
    """按 JSON Schema 子集校验，返回错误列表（空 = 通过）。"""
    errors: List[str] = []
    if not isinstance(schema, dict):
        return errors
    if "type" in schema:
        expected = schema["type"]
        py = _TYPE_MAP.get(expected if isinstance(expected, str) else "")
        if py is not None:
            if expected in ("integer", "number") and isinstance(value, bool):
                errors.append(f"{path}: 期望 {expected}，收到 bool")
                return errors
            if not isinstance(value, py):
                errors.append(f"{path}: 期望 {expected}，收到 {type(value).__name__}")
                return errors
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: 取值必须是 {schema['enum']} 之一")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < int(schema["minLength"]):
            errors.append(f"{path}: 长度至少 {schema['minLength']}")
        if "maxLength" in schema and len(value) > int(schema["maxLength"]):
            errors.append(f"{path}: 长度至多 {schema['maxLength']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: 不能小于 {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: 不能大于 {schema['maximum']}")
    if isinstance(value, dict):
        for req in schema.get("required") or []:
            if req not in value:
                errors.append(f"{path}: 缺少必填字段 {req}")
        props = schema.get("properties") or {}
        for k, v in value.items():
            if k in props:
                errors.extend(validate_schema(props[k], v, f"{path}.{k}"))
            elif schema.get("additionalProperties") is False:
                errors.append(f"{path}: 不允许的字段 {k}")
    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value[:50]):
            errors.extend(validate_schema(schema["items"], item, f"{path}[{i}]"))
    return errors


def tool_result_text(result: Dict[str, Any]) -> str:
    """从 MCP `tools/call` 结果中提取文本（把 content 数组拼起来）。"""
    if not isinstance(result, dict):
        return str(result)
    parts: List[str] = []
    for item in result.get("content") or []:
        if isinstance(item, dict):
            if item.get("type") == "text":
                parts.append(str(item.get("text", "")))
            elif item.get("type") == "resource":
                parts.append(str((item.get("resource") or {}).get("text", "")))
    if not parts and "structuredContent" in result:
        parts.append(json.dumps(result["structuredContent"], ensure_ascii=False))
    return "\n".join(p for p in parts if p)
