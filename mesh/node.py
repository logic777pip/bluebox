#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mesh/node.py — 节点代理：向协调器报到、领任务、本地执行、上报事件、断网续传。

一次 `run_once()` 做的事
-----------------------
    1. 心跳（携带能力通告：本机安全工具 + 可执行动作）
    2. 执行协调器下发的任务（`action` / `discover` / `probe`）
       · `action` 走本地 `ActionExecutor`（R3 + PDCERF + 保护对象 + R5）
       · 不可逆动作在本地只会挂起为待确认，并**向协调器登记审批单**
    3. 处理协调器返回的审批结论：approved → 用本地签名完成两阶段确认并执行；
       rejected → 丢弃并记事件
    4. 把离线期间攒下的事件/结果补发（store-and-forward）

断网行为
--------
协调器不可达时，节点**照常做本地分析**，事件与任务结果写入 `spool.jsonl`；
下次连上后按顺序补发。补发是幂等的：
  * 事件按 `id` 去重（协调器侧 `_event_ids`）
  * 任务结果按 `task_id` 重复提交等价（后写覆盖，状态一致）

⚠ 节点**不能**自己批准不可逆动作：它不持有 admin/approval 密钥，
只能通过协调器的审批记录 + 本地两阶段签名完成执行。
"""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from security.action_schema import Action, ConfirmationError, SchemaError, validate_action  # noqa: E402
from security.sanitize import get_logger, mask_text  # noqa: E402

from mesh.protocol import MeshError  # noqa: E402
from mesh.transport import MeshApiError, MeshClient, MeshTransportError  # noqa: E402

LOG = get_logger("mesh.node")

__all__ = ["NodeConfig", "NodeAgent"]


@dataclass
class NodeConfig:
    node_id: str
    coordinator_url: str
    token: str
    heartbeat_seconds: float = 10.0
    spool_dir: Optional[Path] = None
    timeout: float = 10.0
    max_tasks_per_cycle: int = 5
    meta: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any], *, base_dir: Optional[Path] = None) -> "NodeConfig":
        spool = raw.get("spool_dir")
        spool_path = None
        if spool:
            p = Path(spool)
            spool_path = p if p.is_absolute() else ((base_dir or PROJECT_ROOT) / p)
        return cls(
            node_id=str(raw.get("node_id") or ""),
            coordinator_url=str(raw.get("coordinator_url") or ""),
            token=str(raw.get("token") or ""),
            heartbeat_seconds=float(raw.get("heartbeat_seconds", 10.0)),
            spool_dir=spool_path,
            timeout=float(raw.get("timeout", 10.0)),
            max_tasks_per_cycle=int(raw.get("max_tasks_per_cycle", 5)),
            meta=dict(raw.get("meta") or {}),
        )


class NodeAgent:
    def __init__(
        self,
        config: NodeConfig,
        *,
        executor: Any = None,
        executor_factory: Any = None,
        client: Optional[MeshClient] = None,
    ) -> None:
        if not config.node_id or not config.token:
            raise ValueError("节点配置缺少 node_id / token（先由管理员在协调器侧创建节点）")
        self.cfg = config
        self.node_id = config.node_id
        self.token = config.token
        self.client = client or MeshClient(config.coordinator_url, timeout=config.timeout)
        self._executor = executor
        self._executor_factory = executor_factory
        self._cases: Dict[str, Any] = {}
        self.pending: Dict[str, Dict[str, Any]] = {}
        self._caps_cache: Optional[Dict[str, Any]] = None
        self.stats: Dict[str, int] = {
            "heartbeats": 0, "tasks_done": 0, "tasks_failed": 0,
            "approvals_applied": 0, "spooled": 0, "flushed": 0, "spool_dropped": 0,
        }
        self.spool_dir = Path(config.spool_dir) if config.spool_dir else (PROJECT_ROOT / "logs" / "mesh" / "spool")
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        self.spool_path = self.spool_dir / "spool.jsonl"

    # ------------------------------------------------------------------ #
    #  依赖
    # ------------------------------------------------------------------ #
    @property
    def executor(self) -> Any:
        if self._executor is None:
            if self._executor_factory is not None:
                self._executor = self._executor_factory()
            else:
                from actions.executor import ActionExecutor  # noqa: PLC0415
                self._executor = ActionExecutor.from_config()
        return self._executor

    def _case(self, case_id: str) -> Any:
        from actions.pdcerf import CaseState  # noqa: PLC0415
        cid = case_id or "default"
        case = self._cases.get(cid)
        if case is None:
            case = CaseState(case_id=cid)
            self._cases[cid] = case
        return case

    # ------------------------------------------------------------------ #
    #  能力通告
    # ------------------------------------------------------------------ #
    def capabilities(self) -> Dict[str, Any]:
        if self._caps_cache is not None:
            return self._caps_cache
        actions: set = set()
        try:
            for ad in getattr(self.executor, "adapters", []) or []:
                actions.update(ad.capabilities())
        except Exception:  # noqa: BLE001
            pass
        caps: Dict[str, Any] = {
            "platform": sys.platform, "host": socket.gethostname(),
            "actions": sorted(actions),
            "tools": [],
        }
        try:
            from integration.discovery import detect_tools, build_inventory  # noqa: PLC0415
            det = detect_tools(with_version=False)
            inv = build_inventory(det)
            caps["tools"] = sorted({t["key"] for t in inv["tools"]})
            caps["bindable_actions"] = sorted(inv.get("bindable_actions", {}).keys())
        except Exception as exc:  # noqa: BLE001 — 能力探测失败不应阻塞节点
            caps["discovery_error"] = mask_text(str(exc))
        self._caps_cache = caps
        return caps

    # ------------------------------------------------------------------ #
    #  主循环一步
    # ------------------------------------------------------------------ #
    def run_once(self) -> Dict[str, Any]:
        summary = {"online": False, "tasks": 0, "approvals": 0, "flushed": 0}
        try:
            resp = self.client.request(
                "POST", "/v1/node/heartbeat", role="node", ident=self.node_id,
                secret=self.token,
                payload={"status": "online", "capabilities": self.capabilities(),
                         "host": socket.gethostname(), "meta": self.cfg.meta},
            )
            summary["online"] = True
            self.stats["heartbeats"] += 1
        except MeshTransportError as exc:
            LOG.warning("协调器不可达，进入离线模式（事件将写入 spool）: %s", mask_text(str(exc)))
            return summary
        except MeshApiError as exc:
            LOG.error("心跳被拒（%s）: %s", exc.status, mask_text(exc.message))
            return summary

        tasks = resp.get("tasks") or []
        for task in tasks[: self.cfg.max_tasks_per_cycle]:
            summary["tasks"] += 1
            self._run_task(task)

        approvals = resp.get("approvals") or []
        for ap in approvals:
            if self._apply_approval(ap):
                summary["approvals"] += 1

        summary["flushed"] = self.flush_spool()
        return summary

    def run_forever(self, stop_event: Optional[threading.Event] = None,
                    interval: Optional[float] = None) -> None:
        stop_event = stop_event or threading.Event()
        wait = float(interval if interval is not None else self.cfg.heartbeat_seconds)
        while not stop_event.is_set():
            try:
                self.run_once()
            except Exception as exc:  # noqa: BLE001 — 常驻进程不能因单轮异常退出
                LOG.error("节点循环异常: %s", mask_text(str(exc)))
            stop_event.wait(wait)

    # ------------------------------------------------------------------ #
    #  任务执行
    # ------------------------------------------------------------------ #
    def _run_task(self, task: Dict[str, Any]) -> None:
        task_id = str(task.get("task_id") or "")
        kind = str(task.get("kind") or "action")
        payload = task.get("payload") or {}
        case_id = str(task.get("case_id") or "default")
        ok, result, error = True, {}, ""
        try:
            if kind == "probe":
                result = {"capabilities": self.capabilities()}
            elif kind == "discover":
                from integration.discovery import detect_tools, build_inventory  # noqa: PLC0415
                result = build_inventory(detect_tools(with_version=bool(payload.get("with_version"))))
            elif kind == "action":
                ok, result, error = self._run_action(payload, case_id)
            else:
                ok, error = False, f"未知任务类型: {kind}"
        except Exception as exc:  # noqa: BLE001
            ok, error = False, f"{type(exc).__name__}: {exc}"
        if ok:
            self.stats["tasks_done"] += 1
        else:
            self.stats["tasks_failed"] += 1
        self._send_or_spool("POST", f"/v1/node/tasks/{task_id}/result", {
            "ok": ok, "result": result, "error": error,
        })

    def _run_action(self, payload: Dict[str, Any], case_id: str):
        raw = {"action": payload.get("action"), "args": payload.get("args") or {}}
        if payload.get("rationale"):
            raw["rationale"] = payload["rationale"]
        case = self._case(case_id)
        res = self.executor.execute(raw, case)
        out = res.to_dict()
        if res.status == "pending_confirmation":
            proposal_id = str(res.output.get("proposal_id") or "")
            try:
                act = validate_action(raw)
                fp = act.fingerprint()
            except SchemaError as exc:
                return False, out, f"动作无法校验: {exc}"
            self.pending[proposal_id] = {"raw": raw, "case_id": case_id, "action": res.action}
            self._send_or_spool("POST", "/v1/node/approvals", {
                "proposal_id": proposal_id, "case_id": case_id, "action": res.action,
                "args": act.args, "fingerprint": fp,
            })
            self._emit(case_id, "approval_requested", {
                "proposal_id": proposal_id, "action": res.action, "args": act.args,
                "fingerprint": fp, "risk": out.get("output", {}).get("risk", ""),
            })
            return True, out, ""
        self._emit(case_id, "action_result", {
            "action": res.action, "status": res.status, "ok": res.ok,
            "adapter": res.adapter, "simulated": res.simulated,
            "observations": res.observations[:800],
        })
        return bool(res.ok), out, res.error

    # ------------------------------------------------------------------ #
    #  审批
    # ------------------------------------------------------------------ #
    def _apply_approval(self, approval: Dict[str, Any]) -> bool:
        proposal_id = str(approval.get("proposal_id") or "")
        status = str(approval.get("status") or "pending")
        if status == "pending" or proposal_id not in self.pending:
            return False
        entry = self.pending.pop(proposal_id)
        case_id = entry["case_id"]
        if status == "rejected":
            self._emit(case_id, "approval_resolved", {
                "proposal_id": proposal_id, "action": entry["action"], "decision": "rejected",
            })
            self.stats["approvals_applied"] += 1
            return True
        if status != "approved":
            return False

        raw = entry["raw"]
        case = self._case(case_id)
        try:
            act = validate_action(raw)
            sig = self.executor.guard.expected_signature(proposal_id, act)
        except (SchemaError, ConfirmationError) as exc:
            self._emit(case_id, "approval_resolved", {
                "proposal_id": proposal_id, "action": entry["action"],
                "decision": "failed", "reason": str(exc),
            })
            return True
        res = self.executor.execute(raw, case, confirmation=(proposal_id, sig))
        self._emit(case_id, "action_result", {
            "action": res.action, "status": res.status, "ok": res.ok,
            "adapter": res.adapter, "simulated": res.simulated,
            "approved_by": approval.get("approvers") or [],
            "observations": res.observations[:800],
        })
        self.stats["approvals_applied"] += 1
        return True

    # ------------------------------------------------------------------ #
    #  事件上报 / 断网续传
    # ------------------------------------------------------------------ #
    def _emit(self, case_id: str, kind: str, payload: Dict[str, Any]) -> None:
        event = {"case_id": case_id or "default", "kind": kind,
                 "payload": payload, "ts": time.time()}
        self._send_or_spool("POST", "/v1/node/events", {"events": [event]})

    def _send_or_spool(self, method: str, path: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        try:
            return self.client.request(method, path, role="node", ident=self.node_id,
                                       secret=self.token, payload=payload)
        except MeshApiError as exc:
            if exc.status < 500:
                # 4xx：配置/权限问题，重放无意义，直接丢弃并记日志
                self.stats["spool_dropped"] += 1
                LOG.error("请求被协调器拒绝（%s %s → %s）: %s", method, path, exc.status,
                          mask_text(exc.message))
                return None
        except MeshTransportError:
            pass
        self._spool_append(method, path, payload)
        self.stats["spooled"] += 1
        return None

    def _spool_append(self, method: str, path: str, payload: Dict[str, Any]) -> None:
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        with self.spool_path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps({"method": method, "path": path, "payload": payload},
                                ensure_ascii=False) + "\n")

    def flush_spool(self) -> int:
        """补发离线期间攒下的事件/结果。返回成功条数。"""
        if not self.spool_path.exists():
            return 0
        lines = [ln for ln in self.spool_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return 0
        sent = 0
        remaining: List[str] = []
        for idx, line in enumerate(lines):
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            try:
                self.client.request(item.get("method", "POST"), item["path"], role="node",
                                    ident=self.node_id, secret=self.token,
                                    payload=item.get("payload") or {})
                sent += 1
            except MeshApiError as exc:
                if exc.status < 500:
                    self.stats["spool_dropped"] += 1
                    continue
                remaining = lines[idx:]
                break
            except MeshTransportError:
                remaining = lines[idx:]
                break
        self.spool_path.write_text("".join(l + "\n" for l in remaining), encoding="utf-8")
        self.stats["flushed"] += sent
        return sent

    # ------------------------------------------------------------------ #
    def close(self) -> None:
        pass
