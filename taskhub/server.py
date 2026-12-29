#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""taskhub/server.py — bluebox 任务接受 HTTP 接口。

端点（前缀 /api/agent/v1）：
    GET  /health                         公开最小响应（无鉴权、无敏感信息）
    GET  /manifest                       任务类型清单（需鉴权）
    POST /tasks                          接受一条任务并执行（需鉴权）
    GET  /tasks                          最近任务列表（需鉴权）
    GET  /tasks/<task_id>                任务状态/结果（需鉴权）
    POST /tasks/<task_id>/cancel         标记取消（需鉴权；同步任务无法中断正在执行的调用）

鉴权与来源：
    本机（回环）        X-Agent-Token
    白名单主机          加密信封（见 taskhub/envelope.py），否则 403
    其他来源            403
所有请求（放行/拒绝）写审计 logs/taskhub_audit.jsonl。
"""

from __future__ import annotations

import json
import re
import socket
import threading
import time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from . import __version__
from .auth import authenticate
from .config import TaskHubConfig, load_config, load_token
from .envelope import NonceCache
from .handlers import BlockedError, ParamError, UnknownKind, dispatch, manifest

__all__ = ["TaskHubServer", "make_server", "serve", "AuditWriter"]

TASK_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class AuditWriter:
    """线程安全的审计日志追加（JSONL）。"""

    def __init__(self, path) -> None:
        from pathlib import Path
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, rec: Dict[str, Any]) -> None:
        rec = dict(rec)
        rec.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
        line = json.dumps(rec, ensure_ascii=False, default=str)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")


class TaskHubServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, *, config: TaskHubConfig, token: str, quiet: bool = False):
        super().__init__(addr, handler)
        self.config = config
        self.token = token
        self.quiet = quiet
        self.nonce_cache = NonceCache(config.nonce_cache_size)
        self.tasks: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self.tasks_lock = threading.Lock()
        self.audit = AuditWriter(config.resolve(config.audit_path))
        self.task_log = AuditWriter(config.resolve(config.task_log_path))

    def remember(self, rec: Dict[str, Any]) -> None:
        with self.tasks_lock:
            self.tasks[rec["task_id"]] = rec
            while len(self.tasks) > 500:
                self.tasks.popitem(last=False)
        self.task_log.write(rec)


class TaskHubHandler(BaseHTTPRequestHandler):
    server_version = "BlueboxTaskHub/" + __version__
    protocol_version = "HTTP/1.1"

    # ---- 工具 ----
    def log_message(self, fmt: str, *args) -> None:  # noqa: D401
        if not getattr(self.server, "quiet", False):
            try:
                super().log_message(fmt, *args)
            except Exception:
                pass

    def _send(self, code: int, obj: Any) -> None:
        body = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self) -> None:  # noqa: N802
        self._handle("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle("POST")

    # ---- 主流程 ----
    def _handle(self, method: str) -> None:
        srv: TaskHubServer = self.server  # type: ignore[assignment]
        cfg = srv.config
        peer = self.client_address[0]
        path = urlparse(self.path).path.rstrip("/") or "/"

        if method == "GET" and path == "/api/agent/v1/health":
            self._send(200, {"ok": True, "service": "bluebox-taskhub", "version": __version__,
                             "node": socket.gethostname()})
            return

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > cfg.max_body_bytes:
            srv.audit.write({"peer": peer, "method": method, "path": path, "decision": "deny",
                             "reason": "body_too_large", "bytes": length})
            self._send(413, {"ok": False, "error": "body_too_large"})
            return
        raw = self.rfile.read(length) if length > 0 else b""
        headers = {k.lower(): v for k, v in self.headers.items()}

        auth = authenticate(cfg, srv.token, peer, headers, raw, srv.nonce_cache)
        if not auth.ok:
            srv.audit.write({"peer": peer, "method": method, "path": path, "decision": "deny",
                             "reason": auth.reason})
            code = 403 if auth.reason in ("peer_not_allowed", "remote_requires_encrypted_envelope") else 401
            self._send(code, {"ok": False, "error": auth.reason})
            return

        payload = auth.payload or {}
        mode = auth.mode
        try:
            code, resp, audit_extra = self._route(srv, cfg, method, path, payload, mode, peer)
        except Exception as e:  # noqa: BLE001
            code, resp, audit_extra = 500, {"ok": False, "error": f"internal: {type(e).__name__}: {e}"}, {}
        audit_rec = {"peer": peer, "mode": mode, "method": method, "path": path,
                     "decision": "allow" if code < 400 else "deny", "http": code}
        audit_rec.update(audit_extra or {})
        srv.audit.write(audit_rec)
        self._send(code, resp)

    def _route(self, srv: TaskHubServer, cfg: TaskHubConfig, method: str, path: str,
               payload: Dict[str, Any], mode: str, peer: str) -> Tuple[int, Dict[str, Any], Dict[str, Any]]:
        base = "/api/agent/v1"

        if method == "GET" and path == base + "/manifest":
            m = manifest(cfg)
            m["ok"] = True
            m["mode"] = mode
            return 200, m, {"action": "manifest"}

        if method == "POST" and path == base + "/tasks":
            return self._accept_task(srv, cfg, payload, mode, peer)

        if method == "GET" and path == base + "/tasks":
            with srv.tasks_lock:
                items = list(srv.tasks.values())[-100:]
            return 200, {"ok": True, "tasks": items}, {"action": "list_tasks", "count": len(items)}

        if path.startswith(base + "/tasks/"):
            rest = path[len(base + "/tasks/"):]
            parts = rest.split("/")
            task_id = parts[0]
            if method == "GET" and len(parts) == 1:
                with srv.tasks_lock:
                    rec = srv.tasks.get(task_id)
                if rec is None:
                    return 404, {"ok": False, "error": "unknown_task"}, {"action": "get_task", "task_id": task_id}
                return 200, {"ok": True, **rec}, {"action": "get_task", "task_id": task_id}
            if method == "POST" and len(parts) == 2 and parts[1] == "cancel":
                with srv.tasks_lock:
                    rec = srv.tasks.get(task_id)
                    if rec is None:
                        return 404, {"ok": False, "error": "unknown_task"}, {"action": "cancel", "task_id": task_id}
                    if rec.get("status") in ("done", "failed", "blocked", "cancelled"):
                        return 200, {"ok": True, **rec}, {"action": "cancel", "task_id": task_id, "note": "already_final"}
                    rec["status"] = "cancelled"
                    rec["cancelled_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
                    srv.remember(rec)
                    return 200, {"ok": True, **rec}, {"action": "cancel", "task_id": task_id}

        return 404, {"ok": False, "error": "not_found"}, {}

    def _accept_task(self, srv: TaskHubServer, cfg: TaskHubConfig, payload: Dict[str, Any],
                     mode: str, peer: str) -> Tuple[int, Dict[str, Any], Dict[str, Any]]:
        task_id = str(payload.get("task_id") or "").strip()
        if not TASK_ID_RE.match(task_id):
            return 400, {"ok": False, "error": "invalid_task_id"}, {"action": "accept_task", "reason": "invalid_task_id"}
        kind = str(payload.get("kind") or "").strip()
        params = payload.get("params") or {}
        if not isinstance(params, dict):
            return 400, {"ok": False, "error": "params_must_be_object"}, {"action": "accept_task", "task_id": task_id}

        with srv.tasks_lock:
            existing = srv.tasks.get(task_id)
        if existing is not None:
            return 200, {"ok": True, **existing}, {"action": "accept_task", "task_id": task_id, "kind": kind, "duplicate": True}

        ctx = {"task_id": task_id, "scope_ref": str(payload.get("scope_ref") or ""),
               "issued_by": str(payload.get("issued_by") or ""), "mode": mode}
        created = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        started = time.time()
        try:
            status, result = dispatch(kind, params, ctx, cfg=cfg, mode=mode)
            error = ""
            code = 200
        except UnknownKind:
            return 400, {"ok": False, "error": f"unknown_kind: {kind}"}, {"action": "accept_task", "task_id": task_id, "kind": kind, "reason": "unknown_kind"}
        except ParamError as e:
            return 400, {"ok": False, "error": f"invalid_params: {e}"}, {"action": "accept_task", "task_id": task_id, "kind": kind, "reason": "invalid_params"}
        except BlockedError as e:
            status, result, error, code = "blocked", {"reason": str(e)}, str(e), 403

        rec: Dict[str, Any] = {
            "task_id": task_id,
            "kind": kind,
            "status": status,
            "result": result,
            "error": error,
            "scope_ref": ctx["scope_ref"],
            "issued_by": ctx["issued_by"],
            "mode": mode,
            "peer": peer,
            "title": str(payload.get("title") or "")[:200],
            "created_at": created,
            "elapsed_s": round(time.time() - started, 3),
        }
        if code < 400:
            srv.remember(rec)
        resp = {"ok": code < 400, **rec} if code < 400 else {"ok": False, "error": error, **rec}
        return code, resp, {"action": "accept_task", "task_id": task_id, "kind": kind, "status": status}


def make_server(cfg: TaskHubConfig, *, token: Optional[str] = None, host: Optional[str] = None,
                port: Optional[int] = None, quiet: bool = True) -> TaskHubServer:
    tok = token if token is not None else load_token(cfg)
    bind_host = host if host is not None else cfg.bind_host
    bind_port = int(port if port is not None else cfg.port)
    return TaskHubServer((bind_host, bind_port), TaskHubHandler, config=cfg, token=tok, quiet=quiet)


def serve(config_path: Optional[str] = None, *, host: Optional[str] = None, port: Optional[int] = None) -> int:
    cfg = load_config(config_path)
    if not cfg.enabled:
        print("[taskhub] 配置 enabled=false，不启动")
        return 0
    srv = make_server(cfg, host=host, port=port, quiet=False)
    addr = srv.server_address
    print(f"[taskhub] bluebox 任务接受接口已启动: http://{addr[0]}:{addr[1]}")
    print(f"[taskhub] 允许来源: 本机回环 + 白名单 {cfg.allowed_hosts or '（无）'}")
    print(f"[taskhub] 审计: {cfg.resolve(cfg.audit_path)}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
