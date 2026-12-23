#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mesh/transport.py — mesh 的 HTTP 传输（纯标准库）与服务端验签。

* `MeshHTTPServer` — ThreadingHTTPServer 薄封装：把 (method, path, body, headers, query)
  交给 router；router 返回 `(status, payload_dict)`。
* `MeshClient`     — urllib 客户端：自动签名、超时、**只对 GET 重试**（R2：只有幂等请求才重试）。
* `verify_headers` — 服务端验签（角色/节点 token/时间戳窗口/nonce 去重）。

请求签名覆盖**整个请求目标**（`self.path`，含查询串），所以查询参数被篡改同样会验签失败。
"""

from __future__ import annotations

import json
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple

from mesh.protocol import (
    MESH_PROTOCOL_VERSION,
    MeshAuthError,
    MeshProtocolError,
    MeshReplayError,
    NonceCache,
    sign_request,
    verify_signature,
)

__all__ = [
    "MeshHttpError",
    "MeshTransportError",
    "MeshApiError",
    "sign_headers",
    "verify_headers",
    "MeshHTTPServer",
    "MeshClient",
]

MAX_BODY_BYTES = 2 * 1024 * 1024


class MeshHttpError(Exception):
    """router 主动抛出的 HTTP 错误。"""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = int(status)
        self.message = str(message)


class MeshTransportError(RuntimeError):
    """客户端传输失败（连不上 / 超时 / 连接被拒）。"""


class MeshApiError(RuntimeError):
    """服务端返回非 2xx。"""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = int(status)
        self.message = str(message)


# --------------------------------------------------------------------------- #
#  签名
# --------------------------------------------------------------------------- #

def sign_headers(role: str, ident: str, secret: str, method: str, path: str, body: bytes,
                 *, ts: Optional[int] = None, nonce: Optional[str] = None) -> Dict[str, str]:
    ts_i = int(ts if ts is not None else time.time())
    nonce_v = nonce or secrets.token_hex(16)
    sig = sign_request(secret, method, path, ts_i, nonce_v, body)
    return {
        "X-BT-Protocol": MESH_PROTOCOL_VERSION,
        "X-BT-Role": role,
        "X-BT-Id": str(ident),
        "X-BT-Ts": str(ts_i),
        "X-BT-Nonce": nonce_v,
        "X-BT-Sig": sig,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def verify_headers(
    headers: Dict[str, str], method: str, path: str, body: bytes, *,
    key_lookup: Callable[[str, str], Optional[str]],
    nonce_cache: NonceCache,
    now: Optional[float] = None,
) -> Tuple[str, str]:
    """验签。成功返回 (role, ident)；失败抛 MeshHttpError(401/409)。"""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    proto = h.get("x-bt-protocol", "")
    if proto and proto != MESH_PROTOCOL_VERSION:
        raise MeshHttpError(400, f"协议版本不匹配: {proto} ≠ {MESH_PROTOCOL_VERSION}")
    role = h.get("x-bt-role", "")
    ident = h.get("x-bt-id", "")
    if role not in ("node", "admin") or not ident:
        raise MeshHttpError(401, "缺少 X-BT-Role / X-BT-Id")
    secret = key_lookup(role, ident)
    if not secret:
        raise MeshHttpError(401, f"未知或未启用的身份: {role}:{ident}")
    try:
        ts = int(h.get("x-bt-ts", "0"))
    except ValueError as exc:
        raise MeshHttpError(401, "X-BT-Ts 非法") from exc
    nonce = h.get("x-bt-nonce", "")
    sig = h.get("x-bt-sig", "")
    if not nonce or not sig:
        raise MeshHttpError(401, "缺少 X-BT-Nonce / X-BT-Sig")
    if not verify_signature(secret, method, path, ts, nonce, body, sig):
        raise MeshHttpError(401, "签名不匹配")
    try:
        nonce_cache.check(nonce, ts, now=now)
    except MeshReplayError as exc:
        raise MeshHttpError(409, str(exc)) from exc
    except MeshProtocolError as exc:
        raise MeshHttpError(401, str(exc)) from exc
    return role, ident


# --------------------------------------------------------------------------- #
#  服务端
# --------------------------------------------------------------------------- #

class _Handler(BaseHTTPRequestHandler):
    server_version = "BlueTeamMesh/" + MESH_PROTOCOL_VERSION
    protocol_version = "HTTP/1.1"

    def _do(self, method: str) -> None:
        parsed = urllib.parse.urlparse(self.path)
        query = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > MAX_BODY_BYTES:
            self._send(413, {"ok": False, "error": "请求体过大"})
            return
        body = self.rfile.read(length) if length > 0 else b""
        headers = {k.lower(): v for k, v in self.headers.items()}
        router = self.server.router  # type: ignore[attr-defined]
        try:
            status, payload = router.handle(method, self.path, body, headers, query)
        except MeshHttpError as exc:
            status, payload = exc.status, {"ok": False, "error": exc.message}
        except Exception as exc:  # noqa: BLE001 — 服务端不得因单个请求崩溃
            status, payload = 500, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        self._send(int(status), payload)

    def _send(self, status: int, payload: Dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self) -> None:  # noqa: N802
        self._do("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._do("POST")

    def log_message(self, fmt: str, *args: Any) -> None:  # 静默，避免污染 CLI 输出
        pass


class MeshHTTPServer:
    """mesh HTTP 服务端（后台线程运行）。"""

    def __init__(self, router: Any, host: str = "127.0.0.1", port: int = 0,
                 ssl_context: Optional[ssl.SSLContext] = None) -> None:
        self.router = router
        self._httpd = ThreadingHTTPServer((host, int(port)), _Handler)
        self._httpd.router = router  # type: ignore[attr-defined]
        self._httpd.daemon_threads = True
        if ssl_context is not None:
            self._httpd.socket = ssl_context.wrap_socket(self._httpd.socket, server_side=True)
        self._thread: Optional[threading.Thread] = None
        self.scheme = "https" if ssl_context is not None else "http"

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        host = self._httpd.server_address[0]
        return f"{self.scheme}://{host}:{self.port}"

    def start(self) -> "MeshHTTPServer":
        self._thread = threading.Thread(target=self._httpd.serve_forever,
                                        kwargs={"poll_interval": 0.1}, daemon=True,
                                        name="mesh-http")
        self._thread.start()
        return self

    def stop(self) -> None:
        try:
            self._httpd.shutdown()
        except Exception:  # noqa: BLE001
            pass
        try:
            self._httpd.server_close()
        except Exception:  # noqa: BLE001
            pass
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None

    def __enter__(self) -> "MeshHTTPServer":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()


# --------------------------------------------------------------------------- #
#  客户端
# --------------------------------------------------------------------------- #

class MeshClient:
    """带签名的 mesh 客户端。只对 GET 重试（幂等）。"""

    def __init__(self, base_url: str, *, timeout: float = 10.0, get_retries: int = 2) -> None:
        self.base_url = str(base_url).rstrip("/")
        self.timeout = float(timeout)
        self.get_retries = int(get_retries)

    def request(self, method: str, path: str, *, role: str, ident: str, secret: str,
                payload: Optional[Dict[str, Any]] = None,
                timeout: Optional[float] = None) -> Dict[str, Any]:
        method = method.upper()
        body = b"" if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        url = self.base_url + path
        attempts = (self.get_retries + 1) if method == "GET" else 1
        last_err: Optional[Exception] = None
        for attempt in range(attempts):
            headers = sign_headers(role, ident, secret, method, path, body)
            req = urllib.request.Request(url, data=(body if payload is not None else None),
                                         headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=float(timeout or self.timeout)) as resp:  # noqa: S310
                    raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw) if raw.strip() else {}
            except urllib.error.HTTPError as exc:
                try:
                    detail = exc.read().decode("utf-8", errors="replace")
                    msg = (json.loads(detail) or {}).get("error") or detail[:300]
                except Exception:  # noqa: BLE001
                    msg = str(exc.reason)
                raise MeshApiError(exc.code, str(msg)) from exc
            except (urllib.error.URLError, TimeoutError, OSError, socket.timeout) as exc:
                last_err = exc
                if attempt < attempts - 1:
                    time.sleep(0.2 * (2 ** attempt))
        raise MeshTransportError(f"无法连接协调器 {self.base_url}: {last_err}")
