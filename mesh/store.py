#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mesh/store.py — 协调器状态：节点注册表 / 任务队列 / 事件日志 / 审批单。

* 线程安全（RLock）。
* 可选持久化：`state.json`（节点/任务/审批，原子替换）+ `events.jsonl`（只追加）。
* **事件幂等**：按 `id` 去重（节点断网重连后重放不会产生重复事件）。
* 节点 token 存在状态文件里（HMAC 需要服务端持有密钥）——
  状态目录必须限权（创建时 chmod 600/700），文档里明确说明。
"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from mesh.protocol import event_id as derive_event_id

__all__ = ["NodeRecord", "TaskRecord", "ApprovalRecord", "MeshStore"]


def _now() -> float:
    return time.time()


@dataclass
class NodeRecord:
    node_id: str
    name: str
    token: str
    labels: Dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=_now)
    last_seen: float = 0.0
    status: str = "unknown"
    capabilities: Dict[str, Any] = field(default_factory=dict)
    host: str = ""
    meta: Dict[str, Any] = field(default_factory=dict)

    def public(self) -> Dict[str, Any]:
        """对外展示（不含 token）。"""
        d = asdict(self)
        d.pop("token", None)
        return d


@dataclass
class TaskRecord:
    task_id: str
    node: str
    kind: str                      # action | discover | probe
    payload: Dict[str, Any] = field(default_factory=dict)
    case_id: str = ""
    status: str = "pending"        # pending | running | done | failed
    created_at: float = field(default_factory=_now)
    started_at: float = 0.0
    finished_at: float = 0.0
    result: Dict[str, Any] = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ApprovalRecord:
    proposal_id: str
    node: str
    case_id: str
    action: str
    args: Dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""
    required: int = 1
    approvers: List[str] = field(default_factory=list)
    rejecters: List[str] = field(default_factory=list)
    status: str = "pending"        # pending | approved | rejected
    created_at: float = field(default_factory=_now)
    decided_at: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class MeshStore:
    def __init__(self, state_dir: Optional[Path] = None, *, approvals_required: int = 1,
                 node_ttl: float = 120.0) -> None:
        self.state_dir = Path(state_dir) if state_dir else None
        self.approvals_required = max(1, int(approvals_required))
        self.node_ttl = float(node_ttl)
        self._lock = threading.RLock()
        self.nodes: Dict[str, NodeRecord] = {}
        self.tasks: Dict[str, TaskRecord] = {}
        self.approvals: Dict[str, ApprovalRecord] = {}
        self.events: List[Dict[str, Any]] = []
        self._event_ids: set = set()
        if self.state_dir is not None:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.state_dir, 0o700)
            except OSError:
                pass
            self._load()

    # ------------------------------------------------------------------ #
    #  持久化
    # ------------------------------------------------------------------ #
    def _state_path(self) -> Optional[Path]:
        return (self.state_dir / "state.json") if self.state_dir else None

    def _events_path(self) -> Optional[Path]:
        return (self.state_dir / "events.jsonl") if self.state_dir else None

    def _load(self) -> None:
        sp = self._state_path()
        if sp and sp.exists():
            try:
                data = json.loads(sp.read_text(encoding="utf-8"))
                for k, v in (data.get("nodes") or {}).items():
                    self.nodes[k] = NodeRecord(**v)
                for k, v in (data.get("tasks") or {}).items():
                    self.tasks[k] = TaskRecord(**v)
                for k, v in (data.get("approvals") or {}).items():
                    self.approvals[k] = ApprovalRecord(**v)
            except (json.JSONDecodeError, TypeError):
                pass  # 状态损坏时不阻塞启动（从空状态开始）
        ep = self._events_path()
        if ep and ep.exists():
            for line in ep.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                eid = str(ev.get("id") or "")
                if eid and eid not in self._event_ids:
                    self._event_ids.add(eid)
                    self.events.append(ev)

    def _persist(self) -> None:
        sp = self._state_path()
        if not sp:
            return
        payload = {
            "version": 1,
            "saved_at": _now(),
            "nodes": {k: asdict(v) for k, v in self.nodes.items()},
            "tasks": {k: asdict(v) for k, v in self.tasks.items()},
            "approvals": {k: asdict(v) for k, v in self.approvals.items()},
        }
        tmp = sp.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, sp)

    def _append_events_file(self, evs: Iterable[Dict[str, Any]]) -> None:
        ep = self._events_path()
        if not ep:
            return
        with ep.open("a", encoding="utf-8", newline="\n") as fh:
            for ev in evs:
                fh.write(json.dumps(ev, ensure_ascii=False) + "\n")

    # ------------------------------------------------------------------ #
    #  节点
    # ------------------------------------------------------------------ #
    def add_node(self, name: str, labels: Optional[Dict[str, Any]] = None,
                 meta: Optional[Dict[str, Any]] = None) -> NodeRecord:
        with self._lock:
            node_id = f"n-{secrets.token_hex(4)}"
            while node_id in self.nodes:
                node_id = f"n-{secrets.token_hex(4)}"
            rec = NodeRecord(node_id=node_id, name=name or node_id,
                             token=secrets.token_hex(24),
                             labels=dict(labels or {}), meta=dict(meta or {}))
            self.nodes[node_id] = rec
            self._persist()
            return rec

    def get_node(self, node_id: str) -> Optional[NodeRecord]:
        with self._lock:
            return self.nodes.get(node_id)

    def list_nodes(self) -> List[Dict[str, Any]]:
        with self._lock:
            now = _now()
            out = []
            for n in self.nodes.values():
                d = n.public()
                d["online"] = bool(n.last_seen and (now - n.last_seen) <= self.node_ttl)
                out.append(d)
            return out

    def node_token(self, node_id: str) -> Optional[str]:
        with self._lock:
            n = self.nodes.get(node_id)
            return n.token if n else None

    def touch_node(self, node_id: str, payload: Dict[str, Any]) -> Optional[NodeRecord]:
        with self._lock:
            n = self.nodes.get(node_id)
            if n is None:
                return None
            n.last_seen = _now()
            n.status = str(payload.get("status") or "online")
            if isinstance(payload.get("capabilities"), dict):
                n.capabilities = payload["capabilities"]
            if payload.get("host"):
                n.host = str(payload["host"])
            if isinstance(payload.get("meta"), dict):
                n.meta.update(payload["meta"])
            self._persist()
            return n

    # ------------------------------------------------------------------ #
    #  任务
    # ------------------------------------------------------------------ #
    def create_task(self, node: str, kind: str, payload: Optional[Dict[str, Any]] = None,
                    case_id: str = "") -> TaskRecord:
        with self._lock:
            if node not in self.nodes:
                raise KeyError(f"未知节点: {node}")
            rec = TaskRecord(task_id=f"t-{secrets.token_hex(6)}", node=node, kind=str(kind),
                             payload=dict(payload or {}), case_id=str(case_id or ""))
            self.tasks[rec.task_id] = rec
            self._persist()
            return rec

    def list_tasks(self, node: Optional[str] = None, status: Optional[str] = None,
                   limit: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self.tasks.values())
            if node:
                items = [t for t in items if t.node == node]
            if status:
                items = [t for t in items if t.status == status]
            items.sort(key=lambda t: t.created_at)
            return [t.to_dict() for t in items[:limit]]

    def get_task(self, task_id: str) -> Optional[TaskRecord]:
        with self._lock:
            return self.tasks.get(task_id)

    def claim_tasks(self, node: str, limit: int = 5) -> List[Dict[str, Any]]:
        """把该节点的 pending 任务置为 running 并返回。"""
        with self._lock:
            pending = [t for t in self.tasks.values()
                       if t.node == node and t.status == "pending"]
            pending.sort(key=lambda t: t.created_at)
            out: List[Dict[str, Any]] = []
            for t in pending[:max(0, limit)]:
                t.status = "running"
                t.started_at = _now()
                out.append(t.to_dict())
            if out:
                self._persist()
            return out

    def finish_task(self, task_id: str, node: str, *, ok: bool,
                    result: Optional[Dict[str, Any]] = None, error: str = "") -> TaskRecord:
        with self._lock:
            t = self.tasks.get(task_id)
            if t is None:
                raise KeyError(f"未知任务: {task_id}")
            if t.node != node:
                raise PermissionError(f"任务 {task_id} 不属于节点 {node}")
            t.status = "done" if ok else "failed"
            t.finished_at = _now()
            t.result = dict(result or {})
            t.error = str(error or "")
            self._persist()
            return t

    # ------------------------------------------------------------------ #
    #  事件
    # ------------------------------------------------------------------ #
    def append_events(self, node: str, events: Iterable[Dict[str, Any]]) -> Dict[str, int]:
        accepted = duplicates = 0
        new_events: List[Dict[str, Any]] = []
        with self._lock:
            for raw in events:
                if not isinstance(raw, dict):
                    continue
                ev = dict(raw)
                ev["node"] = node
                ev.setdefault("ts", _now())
                eid = str(ev.get("id") or "")
                if not eid:
                    eid = derive_event_id({k: ev.get(k) for k in
                                           ("case_id", "node", "kind", "payload", "ts")})
                    ev["id"] = eid
                if eid in self._event_ids:
                    duplicates += 1
                    continue
                self._event_ids.add(eid)
                ev["received_at"] = _now()
                self.events.append(ev)
                new_events.append(ev)
                accepted += 1
            if new_events:
                self._append_events_file(new_events)
        return {"accepted": accepted, "duplicates": duplicates}

    def list_events(self, case_id: Optional[str] = None, since: float = 0.0,
                    limit: int = 500) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self.events)
        if case_id:
            items = [e for e in items if e.get("case_id") == case_id]
        if since:
            items = [e for e in items if float(e.get("ts") or 0) > float(since)]
        items.sort(key=lambda e: float(e.get("ts") or 0))
        return items[-limit:] if limit else items

    # ------------------------------------------------------------------ #
    #  审批
    # ------------------------------------------------------------------ #
    def request_approval(self, node: str, case_id: str, proposal_id: str,
                         action: str, args: Dict[str, Any], fingerprint: str,
                         required: Optional[int] = None) -> ApprovalRecord:
        with self._lock:
            existing = self.approvals.get(proposal_id)
            if existing is not None:
                return existing
            rec = ApprovalRecord(
                proposal_id=proposal_id, node=node, case_id=case_id, action=action,
                args=dict(args or {}), fingerprint=fingerprint,
                required=int(required if required is not None else self.approvals_required),
            )
            self.approvals[proposal_id] = rec
            self._persist()
            return rec

    def decide_approval(self, proposal_id: str, approver: str, decision: str) -> ApprovalRecord:
        with self._lock:
            rec = self.approvals.get(proposal_id)
            if rec is None:
                raise KeyError(f"未知审批单: {proposal_id}")
            if rec.status != "pending":
                return rec
            decision = (decision or "").lower()
            approver = (approver or "admin").strip() or "admin"
            if decision == "reject":
                if approver not in rec.rejecters:
                    rec.rejecters.append(approver)
                rec.status = "rejected"
                rec.decided_at = _now()
            elif decision == "approve":
                if approver not in rec.approvers:
                    rec.approvers.append(approver)
                if len(rec.approvers) >= rec.required:
                    rec.status = "approved"
                    rec.decided_at = _now()
            else:
                raise ValueError(f"decision 只能是 approve|reject，收到 {decision!r}")
            self._persist()
            return rec

    def approvals_for_node(self, node: str) -> List[Dict[str, Any]]:
        with self._lock:
            items = [a for a in self.approvals.values() if a.node == node]
            items.sort(key=lambda a: a.created_at)
            return [a.to_dict() for a in items]

    def list_approvals(self, node: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self.approvals.values())
            if node:
                items = [a for a in items if a.node == node]
            items.sort(key=lambda a: a.created_at)
            return [a.to_dict() for a in items]

    # ------------------------------------------------------------------ #
    #  案例聚合
    # ------------------------------------------------------------------ #
    def case_view(self, case_id: str) -> Dict[str, Any]:
        events = self.list_events(case_id=case_id, limit=0)
        approvals = [a for a in self.list_approvals() if a.get("case_id") == case_id]
        actions = [e for e in events if e.get("kind") in ("action_result", "approval_requested",
                                                          "approval_resolved")]
        nodes = sorted({str(e.get("node")) for e in events if e.get("node")})
        return {
            "case_id": case_id, "event_count": len(events), "events": events,
            "approvals": approvals, "actions": actions, "nodes": nodes,
        }
