#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""integration/mcp/client.py — MCP 客户端（stdio 与 streamable-HTTP 两种传输）。

用途：把**外部 MCP 服务器**提供的工具接入本系统。
默认策略是「**接入不等于授权**」：连接成功只是拿到工具清单，
真正能被 Agent 调用的工具必须在 `allowed_tools` 白名单里（见 bridge.py）。

传输
----
* `McpStdioClient`  —— 子进程 + 行分隔 JSON-RPC（MCP 标准 stdio 传输）
* `McpHttpClient`   —— POST JSON-RPC；响应为 `application/json` 或 `text/event-stream`
                       支持 `Mcp-Session-Id` 会话头。

稳健性
------
* 所有请求都有超时；超时后抛 `McpError`（不会无限挂住 ReAct 循环）。
* 后台读线程把响应按 `id` 投递，避免「服务端先发通知」导致响应错位。
* 关闭时先关 stdin 再 terminate，最后 kill。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from integration.mcp.protocol import (  # noqa: E402
    ERROR_INTERNAL,
    ERROR_METHOD_NOT_FOUND,
    ERROR_PARSE,
    MCP_PROTOCOL_VERSION,
    JsonRpcError,
    dumps,
    loads,
    make_error,
    make_notification,
    make_request,
    tool_result_text,
)

__all__ = ["McpError", "McpStdioClient", "McpHttpClient", "MCP_CLIENT_NAME", "MCP_CLIENT_VERSION"]

MCP_CLIENT_NAME = "blue-team-agent"
MCP_CLIENT_VERSION = "1.0.0"


class McpError(RuntimeError):
    """MCP 调用失败（传输 / 协议 / 服务端错误）。"""


class _BaseMcpClient:
    def __init__(self, *, timeout: float = 10.0) -> None:
        self.timeout = float(timeout)
        self._next_id = 0
        self._id_lock = threading.Lock()
        self.server_info: Dict[str, Any] = {}
        self.server_capabilities: Dict[str, Any] = {}
        self._notifications: List[Dict[str, Any]] = []

    def _new_id(self) -> int:
        with self._id_lock:
            self._next_id += 1
            return self._next_id

    def initialize(self) -> Dict[str, Any]:
        res = self.request("initialize", {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": MCP_CLIENT_NAME, "version": MCP_CLIENT_VERSION},
        })
        self.server_info = dict((res or {}).get("serverInfo") or {})
        self.server_capabilities = dict((res or {}).get("capabilities") or {})
        self.notify("notifications/initialized")
        return res or {}

    # -- 高层 API -- #
    def list_tools(self) -> List[Dict[str, Any]]:
        res = self.request("tools/list", {}) or {}
        tools = res.get("tools") or []
        return [t for t in tools if isinstance(t, dict) and t.get("name")]

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None,
                  timeout: Optional[float] = None) -> Dict[str, Any]:
        return self.request("tools/call", {"name": name, "arguments": arguments or {}},
                            timeout=timeout) or {}

    def call_tool_text(self, name: str, arguments: Optional[Dict[str, Any]] = None,
                       timeout: Optional[float] = None) -> str:
        return tool_result_text(self.call_tool(name, arguments, timeout))

    def list_resources(self) -> List[Dict[str, Any]]:
        res = self.request("resources/list", {}) or {}
        return list(res.get("resources") or [])

    def read_resource(self, uri: str) -> str:
        res = self.request("resources/read", {"uri": uri}) or {}
        parts: List[str] = []
        for c in res.get("contents") or []:
            if isinstance(c, dict):
                parts.append(str(c.get("text", "")))
        return "\n".join(p for p in parts if p)

    def list_prompts(self) -> List[Dict[str, Any]]:
        res = self.request("prompts/list", {}) or {}
        return list(res.get("prompts") or [])

    # -- 抽象 -- #
    def request(self, method: str, params: Optional[Dict[str, Any]] = None,
                timeout: Optional[float] = None) -> Any:
        raise NotImplementedError

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError

    def __enter__(self) -> "_BaseMcpClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class McpStdioClient(_BaseMcpClient):
    """子进程 stdio 传输。"""

    def __init__(self, command: Sequence[str], *,
                 env: Optional[Dict[str, str]] = None,
                 cwd: Optional[str] = None,
                 timeout: float = 10.0) -> None:
        super().__init__(timeout=timeout)
        self.command = [str(c) for c in command]
        self.env = dict(env or {})
        self.cwd = cwd
        self._proc: Optional[subprocess.Popen] = None
        self._cond = threading.Condition()
        self._responses: Dict[Any, Dict[str, Any]] = {}
        self._reader: Optional[threading.Thread] = None
        self._closed = False
        self._protocol_notes: List[str] = []

    # -- 生命周期 -- #
    def start(self) -> "McpStdioClient":
        if self._proc is not None:
            return self
        env = os.environ.copy()
        # 子进程不要继承掉外部环境的编码/代理干扰
        env.setdefault("PYTHONIOENCODING", "utf-8")
        env.update(self.env)
        try:
            self._proc = subprocess.Popen(  # noqa: S603 — 命令来自运维配置，非模型输出
                self.command,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace", bufsize=1,
                env=env, cwd=self.cwd, shell=False,
            )
        except OSError as exc:
            raise McpError(f"无法启动 MCP 服务器 {self.command[:1]}: {exc}") from exc
        self._reader = threading.Thread(target=self._read_loop, name="mcp-stdio-reader",
                                        daemon=True)
        self._reader.start()
        return self

    def _read_loop(self) -> None:
        proc = self._proc
        assert proc is not None and proc.stdout is not None
        try:
            for line in proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = loads(line)
                except JsonRpcError:
                    self._protocol_notes.append(line[:200])
                    continue
                if msg is None:
                    continue
                if "id" in msg and ("result" in msg or "error" in msg):
                    with self._cond:
                        self._responses[msg["id"]] = msg
                        self._cond.notify_all()
                elif "id" in msg and "method" in msg:
                    # 服务端反向请求（sampling / roots）：客户端不支持，明确回错
                    try:
                        self._send(make_error(msg["id"], ERROR_METHOD_NOT_FOUND,
                                              f"client does not support {msg.get('method')}"))
                    except Exception:  # noqa: BLE001
                        pass
                else:
                    self._notifications.append(msg)
        except Exception as exc:  # noqa: BLE001 — 读线程不能把异常抛到主线程之外
            self._protocol_notes.append(f"reader error: {exc}")
        finally:
            with self._cond:
                self._cond.notify_all()

    # -- 收发 -- #
    def _send(self, msg: Dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or self._closed:
            raise McpError("MCP 连接已关闭")
        try:
            proc.stdin.write(dumps(msg) + "\n")
            proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise McpError(f"写入 MCP 服务器失败（进程可能已退出）: {exc}") from exc

    def request(self, method: str, params: Optional[Dict[str, Any]] = None,
                timeout: Optional[float] = None) -> Any:
        if self._proc is None:
            self.start()
        rid = self._new_id()
        self._send(make_request(rid, method, params))
        deadline = time.time() + float(timeout if timeout is not None else self.timeout)
        with self._cond:
            while rid not in self._responses:
                remaining = deadline - time.time()
                if remaining <= 0:
                    raise McpError(f"MCP 请求超时: {method}（{timeout or self.timeout}s）")
                if self._proc is not None and self._proc.poll() is not None:
                    raise McpError(
                        f"MCP 服务器已退出（rc={self._proc.returncode}）; "
                        f"stderr: {self._stderr_tail()}")
                self._cond.wait(timeout=min(remaining, 0.25))
            msg = self._responses.pop(rid)
        if "error" in msg:
            err = msg["error"] or {}
            raise McpError(f"{method} 失败: [{err.get('code')}] {err.get('message')}")
        return msg.get("result")

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        if self._proc is None:
            self.start()
        self._send(make_notification(method, params))

    def _stderr_tail(self) -> str:
        try:
            if self._proc and self._proc.stderr:
                # 非阻塞粗略读取：只取已缓冲内容（不要在正常路径上阻塞）
                import select  # noqa: PLC0415
                r, _, _ = select.select([self._proc.stderr], [], [], 0.05)
                if r:
                    return (self._proc.stderr.readline() or "").strip()[:300]
        except Exception:  # noqa: BLE001
            pass
        return ""

    # -- 关闭 -- #
    def close(self) -> None:
        self._closed = True
        proc = self._proc
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            proc.wait(timeout=2)
        except Exception:  # noqa: BLE001
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass
        self._proc = None


class McpHttpClient(_BaseMcpClient):
    """streamable-HTTP 传输（POST JSON-RPC，响应可为 JSON 或 SSE）。"""

    def __init__(self, url: str, *, headers: Optional[Dict[str, str]] = None,
                 token_env: str = "", timeout: float = 10.0) -> None:
        super().__init__(timeout=timeout)
        self.url = url
        self.headers = dict(headers or {})
        self.token_env = token_env
        self.session_id = ""
        self._responses: Dict[Any, Dict[str, Any]] = {}

    def _auth_headers(self) -> Dict[str, str]:
        h = {"Content-Type": "application/json",
             "Accept": "application/json, text/event-stream"}
        h.update(self.headers)
        if self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        if self.token_env:
            token = os.environ.get(self.token_env, "")
            if token:
                h["Authorization"] = f"Bearer {token}"
        return h

    def _post(self, msg: Dict[str, Any], timeout: float) -> Optional[Dict[str, Any]]:
        body = dumps(msg).encode("utf-8")
        req = urllib.request.Request(self.url, data=body, headers=self._auth_headers(),
                                     method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
                ctype = (resp.headers.get("Content-Type") or "").lower()
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    self.session_id = sid
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            raise McpError(f"MCP HTTP {exc.code}: {exc.reason}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise McpError(f"MCP HTTP 请求失败: {exc}") from exc
        if "text/event-stream" in ctype:
            return self._parse_sse(raw, msg.get("id"))
        if not raw.strip():
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise McpError(f"MCP HTTP 响应不是合法 JSON: {exc}") from exc

    @staticmethod
    def _parse_sse(raw: str, want_id: Any) -> Optional[Dict[str, Any]]:
        last: Optional[Dict[str, Any]] = None
        for line in raw.splitlines():
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if not data or data == "[DONE]":
                continue
            try:
                obj = json.loads(data)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                if obj.get("id") == want_id:
                    return obj
                last = obj
        return last

    def request(self, method: str, params: Optional[Dict[str, Any]] = None,
                timeout: Optional[float] = None) -> Any:
        rid = self._new_id()
        msg = make_request(rid, method, params)
        resp = self._post(msg, float(timeout if timeout is not None else self.timeout))
        if resp is None:
            raise McpError(f"MCP HTTP 无响应: {method}")
        if "error" in resp:
            err = resp["error"] or {}
            raise McpError(f"{method} 失败: [{err.get('code')}] {err.get('message')}")
        return resp.get("result")

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        msg = make_notification(method, params)
        try:
            self._post(msg, self.timeout)
        except McpError:
            pass  # 通知不要求应答

    def close(self) -> None:
        self.session_id = ""
