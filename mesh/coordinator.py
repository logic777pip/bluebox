#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mesh/coordinator.py — 协调器：节点注册、任务下发、事件汇聚、分布式审批、案例视图。

API 一览（`X-BT-Role` 决定可访问范围）

    无认证
      GET  /v1/health
    管理员（admin_key）
      POST /v1/admin/nodes                     创建节点 → 一次性返回 token
      GET  /v1/admin/nodes                     节点列表（含在线状态）
      POST /v1/admin/tasks                     下发任务（node="*" 广播到所有节点）
      GET  /v1/admin/tasks?node=&status=
      POST /v1/admin/approvals/<proposal_id>   审批：{"decision":"approve|reject"}
      GET  /v1/admin/approvals
      GET  /v1/admin/events?case_id=&since=
      GET  /v1/admin/cases/<case_id>           案例聚合视图
    节点（node token）
      POST /v1/node/heartbeat                  心跳 → 顺带取回待办任务与审批状态
      GET  /v1/node/tasks                      拉取任务
      POST /v1/node/tasks/<task_id>/result     回报任务结果
      POST /v1/node/events                     上报事件（按 id 幂等去重）
      POST /v1/node/approvals                  登记不可逆动作的待审批提案
      GET  /v1/node/approvals                  查看本节点审批状态

节点只能访问**自己**的任务；跨节点访问返回 403。
"""

from __future__ import annotations

import json
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from mesh.protocol import MESH_PROTOCOL_VERSION, NonceCache
from mesh.store import MeshStore
from mesh.transport import MeshHttpError, verify_headers

__all__ = ["Coordinator", "COORDINATOR_VERSION"]

COORDINATOR_VERSION = "1.0.0"


def _json_body(body: bytes) -> Dict[str, Any]:
    if not body:
        return {}
    try:
        obj = json.loads(body.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise MeshHttpError(400, f"请求体不是合法 JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise MeshHttpError(400, "请求体必须是 JSON 对象")
    return obj


class Coordinator:
    def __init__(self, *, admin_key: str, store: Optional[MeshStore] = None,
                 nonce_cache: Optional[NonceCache] = None,
                 approvals_required: int = 1) -> None:
        if not admin_key:
            raise ValueError("admin_key 不能为空（可用环境变量 BT_ADMIN_KEY 提供）")
        self.admin_key = str(admin_key)
        self.store = store or MeshStore(approvals_required=approvals_required)
        self.store.approvals_required = max(1, int(approvals_required))
        self.nonce_cache = nonce_cache or NonceCache()

    # ------------------------------------------------------------------ #
    def key_lookup(self, role: str, ident: str) -> Optional[str]:
        if role == "admin":
            return self.admin_key if ident == "admin" else None
        if role == "node":
            return self.store.node_token(ident)
        return None

    # ------------------------------------------------------------------ #
    def handle(self, method: str, raw_path: str, body: bytes,
               headers: Dict[str, str], query: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        method = method.upper()
        path = urllib.parse.urlparse(raw_path).path.rstrip("/") or "/"

        if method == "GET" and path == "/v1/health":
            return 200, {
                "ok": True, "service": "blue-team-mesh",
                "version": COORDINATOR_VERSION, "protocol": MESH_PROTOCOL_VERSION,
                "time": time.time(), "nodes": len(self.store.nodes),
            }

        role, ident = verify_headers(
            headers, method, raw_path, body,
            key_lookup=self.key_lookup, nonce_cache=self.nonce_cache,
        )

        if path.startswith("/v1/admin/"):
            if role != "admin":
                raise MeshHttpError(403, "需要管理员身份")
            return self._admin(method, path, _json_body(body), query)
        if path.startswith("/v1/node/"):
            if role != "node":
                raise MeshHttpError(403, "需要节点身份")
            return self._node(ident, method, path, _json_body(body), query)
        raise MeshHttpError(404, f"未知路径: {path}")

    # ------------------------------------------------------------------ #
    #  管理员接口
    # ------------------------------------------------------------------ #
    def _admin(self, method: str, path: str, payload: Dict[str, Any],
               query: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        if method == "POST" and path == "/v1/admin/nodes":
            name = str(payload.get("name") or "").strip()
            if not name:
                raise MeshHttpError(400, "缺少 name")
            rec = self.store.add_node(name, payload.get("labels") or {}, payload.get("meta") or {})
            return 201, {"ok": True, "node": rec.public(), "token": rec.token,
                         "note": "token 只在此处返回一次，请写入节点配置"}

        if method == "GET" and path == "/v1/admin/nodes":
            return 200, {"ok": True, "nodes": self.store.list_nodes()}

        if method == "POST" and path == "/v1/admin/tasks":
            node = str(payload.get("node") or "")
            kind = str(payload.get("kind") or "action")
            task_payload = payload.get("payload") if isinstance(payload.get("payload"), dict) else {}
            case_id = str(payload.get("case_id") or "")
            if not node:
                raise MeshHttpError(400, "缺少 node（或 '*' 广播）")
            if node == "*":
                tasks = []
                for n in self.store.nodes.values():
                    t = self.store.create_task(n.node_id, kind, task_payload, case_id)
                    tasks.append(t.to_dict())
                if not tasks:
                    raise MeshHttpError(400, "没有已注册节点可供广播")
                return 201, {"ok": True, "tasks": tasks, "count": len(tasks)}
            try:
                rec = self.store.create_task(node, kind, task_payload, case_id)
            except KeyError as exc:
                raise MeshHttpError(400, str(exc)) from exc
            return 201, {"ok": True, "task": rec.to_dict()}

        if method == "GET" and path == "/v1/admin/tasks":
            return 200, {"ok": True, "tasks": self.store.list_tasks(
                node=query.get("node") or None, status=query.get("status") or None)}

        if method == "POST" and path.startswith("/v1/admin/approvals/"):
            proposal_id = path.rsplit("/", 1)[-1]
            if not proposal_id:
                raise MeshHttpError(400, "缺少 proposal_id")
            decision = str(payload.get("decision") or "").lower()
            approver = str(payload.get("approver") or "admin")
            try:
                rec = self.store.decide_approval(proposal_id, approver, decision)
            except KeyError as exc:
                raise MeshHttpError(404, str(exc)) from exc
            except ValueError as exc:
                raise MeshHttpError(400, str(exc)) from exc
            return 200, {"ok": True, "approval": rec.to_dict()}

        if method == "GET" and path == "/v1/admin/approvals":
            return 200, {"ok": True, "approvals": self.store.list_approvals(
                node=query.get("node") or None)}

        if method == "GET" and path == "/v1/admin/events":
            since = 0.0
            try:
                since = float(query.get("since") or 0)
            except ValueError:
                since = 0.0
            return 200, {"ok": True, "events": self.store.list_events(
                case_id=query.get("case_id") or None, since=since)}

        if method == "GET" and path.startswith("/v1/admin/cases/"):
            case_id = path.rsplit("/", 1)[-1]
            return 200, {"ok": True, **self.store.case_view(case_id)}

        raise MeshHttpError(404, f"未知管理员接口: {method} {path}")

    # ------------------------------------------------------------------ #
    #  节点接口
    # ------------------------------------------------------------------ #
    def _node(self, node_id: str, method: str, path: str, payload: Dict[str, Any],
              query: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        if self.store.get_node(node_id) is None:
            raise MeshHttpError(401, "节点不存在")

        if method == "POST" and path == "/v1/node/heartbeat":
            self.store.touch_node(node_id, payload)
            tasks = self.store.claim_tasks(node_id)
            return 200, {
                "ok": True, "server_time": time.time(),
                "tasks": tasks,
                "approvals": self.store.approvals_for_node(node_id),
            }

        if method == "GET" and path == "/v1/node/tasks":
            return 200, {"ok": True, "tasks": self.store.claim_tasks(node_id)}

        if method == "POST" and path.startswith("/v1/node/tasks/") and path.endswith("/result"):
            parts = path.split("/")
            # /v1/node/tasks/<task_id>/result
            if len(parts) != 6:
                raise MeshHttpError(400, "任务结果路径非法")
            task_id = parts[4]
            try:
                rec = self.store.finish_task(
                    task_id, node_id, ok=bool(payload.get("ok", True)),
                    result=payload.get("result") if isinstance(payload.get("result"), dict) else {},
                    error=str(payload.get("error") or ""))
            except KeyError as exc:
                raise MeshHttpError(404, str(exc)) from exc
            except PermissionError as exc:
                raise MeshHttpError(403, str(exc)) from exc
            return 200, {"ok": True, "task": rec.to_dict()}

        if method == "POST" and path == "/v1/node/events":
            events = payload.get("events")
            if not isinstance(events, list):
                raise MeshHttpError(400, "events 必须是数组")
            stats = self.store.append_events(node_id, events)
            return 200, {"ok": True, **stats}

        if method == "POST" and path == "/v1/node/approvals":
            proposal_id = str(payload.get("proposal_id") or "")
            if not proposal_id:
                raise MeshHttpError(400, "缺少 proposal_id")
            rec = self.store.request_approval(
                node=node_id,
                case_id=str(payload.get("case_id") or ""),
                proposal_id=proposal_id,
                action=str(payload.get("action") or ""),
                args=payload.get("args") if isinstance(payload.get("args"), dict) else {},
                fingerprint=str(payload.get("fingerprint") or ""),
                required=(int(payload["required"]) if isinstance(payload.get("required"), int)
                          else None),
            )
            return 201, {"ok": True, "approval": rec.to_dict()}

        if method == "GET" and path == "/v1/node/approvals":
            return 200, {"ok": True, "approvals": self.store.approvals_for_node(node_id)}

        raise MeshHttpError(404, f"未知节点接口: {method} {path}")
