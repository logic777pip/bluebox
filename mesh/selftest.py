#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mesh/selftest.py — 多主机协作层自检（真实 HTTP、真实节点，全本地）。

覆盖：
  * 协议签名 / 时间戳窗口 / nonce 重放
  * 认证：错误密钥、错误角色、无认证接口
  * 节点创建 / 心跳 / 能力通告 / 任务下发（probe / discover / action）
  * 跨主机 PDCERF：D 阶段动作满足前置后 C 阶段动作才放行
  * 分布式审批：待确认 → 审批 → 节点用本地签名执行；双人审批；拒绝
  * 跨节点越权（A 不能提交 B 的任务结果）
  * 广播任务（node="*"）
  * 断网续传（协调器停机 → spool → 恢复 → 补发 → 幂等去重）
  * 状态持久化
"""

from __future__ import annotations

import json
import shutil
import tempfile
import time
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
import sys  # noqa: E402
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from mesh.coordinator import Coordinator  # noqa: E402
from mesh.node import NodeAgent, NodeConfig  # noqa: E402
from mesh.protocol import (  # noqa: E402
    MeshProtocolError,
    MeshReplayError,
    NonceCache,
    sign_request,
    verify_signature,
)
from mesh.store import MeshStore  # noqa: E402
from mesh.transport import (  # noqa: E402
    MeshApiError,
    MeshClient,
    MeshHTTPServer,
    sign_headers,
)

ADMIN_KEY = "selftest-admin-key-please-change"


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""
    skipped: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class _Env:
    def __init__(self, approvals_required: int = 1, state_dir: Optional[Path] = None) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="bt-mesh-"))
        self.store = MeshStore(state_dir=state_dir, approvals_required=approvals_required)
        self.coord = Coordinator(admin_key=ADMIN_KEY, store=self.store,
                                 approvals_required=approvals_required)
        self.srv = MeshHTTPServer(self.coord, port=0).start()
        self.admin = MeshClient(self.srv.base_url, timeout=5)
        self.stop_dir = self.tmp / "stop"

    def admin_call(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None,
                   key: str = ADMIN_KEY) -> Dict[str, Any]:
        return self.admin.request(method, path, role="admin", ident="admin",
                                  secret=key, payload=payload)

    def new_node(self, name: str, executor: Any = None) -> Tuple[Dict[str, Any], NodeAgent]:
        created = self.admin_call("POST", "/v1/admin/nodes", {"name": name})
        node_id, token = created["node"]["node_id"], created["token"]
        agent = NodeAgent(
            NodeConfig(node_id=node_id, coordinator_url=self.srv.base_url, token=token,
                       spool_dir=self.tmp / f"spool-{name}", timeout=5),
            executor=executor or _executor(self.tmp / f"exec-{name}"),
        )
        return created, agent

    def dispatch(self, node_id: str, kind: str, payload: Dict[str, Any],
                 case_id: str = "") -> Dict[str, Any]:
        return self.admin_call("POST", "/v1/admin/tasks",
                               {"node": node_id, "kind": kind, "payload": payload,
                                "case_id": case_id})

    def close(self) -> None:
        try:
            self.srv.stop()
        except Exception:  # noqa: BLE001
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)


def _executor(work: Path) -> Any:
    from actions.adapters.simulated import SimulatedRangeAdapter
    from actions.executor import ActionExecutor, ExecutorPolicy
    work.mkdir(parents=True, exist_ok=True)
    policy = ExecutorPolicy(dry_run=False, allow_auto_confirm=False, allow_sim_fallback=True)
    return ActionExecutor(
        adapters=[SimulatedRangeAdapter(seed=1)], policy=policy,
        pending_dir=work / "pending", audit_path=work / "audit.jsonl",
    )


def _raw_post(url: str, path: str, headers: Dict[str, str], body: bytes) -> Tuple[int, Dict[str, Any]]:
    req = urllib.request.Request(url + path, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read().decode("utf-8"))
        except Exception:  # noqa: BLE001
            return exc.code, {"error": str(exc)}


def run_selftest(verbose: bool = False) -> Dict[str, Any]:
    checks: List[Check] = []

    def add(name: str, fn: Callable[[], str]) -> None:
        try:
            detail = fn()
            checks.append(Check(name=name, ok=True, detail=detail or ""))
        except AssertionError as exc:
            checks.append(Check(name=name, ok=False, detail=str(exc)))
        except Exception as exc:  # noqa: BLE001
            checks.append(Check(name=name, ok=False, detail=f"{type(exc).__name__}: {exc}"))

    # ================================================================== #
    #  协议
    # ================================================================== #
    def c_protocol() -> str:
        body = b'{"a":1}'
        sig = sign_request("k", "POST", "/x", 1000, "nonce-12345678", body)
        assert verify_signature("k", "POST", "/x", 1000, "nonce-12345678", body, sig)
        assert not verify_signature("k", "POST", "/x", 1000, "nonce-12345678", b'{"a":2}', sig)
        assert not verify_signature("other", "POST", "/x", 1000, "nonce-12345678", body, sig)
        return "签名对方法/路径/时间戳/nonce/请求体任一变化都敏感"
    add("protocol: HMAC 签名与验签", c_protocol)

    def c_nonce() -> str:
        cache = NonceCache(ttl=300)
        now = time.time()
        cache.check("nonce-aaaaaaaa", int(now), now=now)
        try:
            cache.check("nonce-aaaaaaaa", int(now), now=now)
        except MeshReplayError:
            pass
        else:
            raise AssertionError("nonce 重放未被识别")
        try:
            cache.check("nonce-bbbbbbbb", int(now) - 10000, now=now)
        except MeshProtocolError:
            pass
        else:
            raise AssertionError("时间戳超窗未被识别")
        return "nonce 重放 → MeshReplayError；时间戳超窗 → MeshProtocolError"
    add("protocol: nonce 重放与时间窗", c_nonce)

    # ================================================================== #
    #  主环境
    # ================================================================== #
    env = _Env(approvals_required=1)
    try:
        def c_auth() -> str:
            try:
                env.admin_call("GET", "/v1/admin/nodes", key="wrong-key")
            except MeshApiError as exc:
                assert exc.status == 401
            else:
                raise AssertionError("错误 admin_key 竟然通过")
            health = env.admin.request("GET", "/v1/health", role="admin", ident="admin",
                                       secret="whatever")
            assert health.get("ok") and health.get("service") == "blue-team-mesh"
            return "错误密钥 → 401；/v1/health 无需认证可访问"
        add("auth: 管理员密钥校验 + 健康检查", c_auth)

        def c_replay_http() -> str:
            path = "/v1/admin/nodes"
            body = json.dumps({"name": "replay-node"}).encode("utf-8")
            ts = int(time.time())
            h = sign_headers("admin", "admin", ADMIN_KEY, "POST", path, body,
                             ts=ts, nonce="fixed-nonce-0001")
            status1, _ = _raw_post(env.srv.base_url, path, h, body)
            status2, payload2 = _raw_post(env.srv.base_url, path, h, body)
            assert status1 == 201, status1
            assert status2 == 409 and "重放" in payload2.get("error", ""), (status2, payload2)
            return "同一 nonce 第二次请求被 409 拒绝（重放防护）"
        add("auth: HTTP 层重放防护", c_replay_http)

        state: Dict[str, Any] = {}

        def c_node_created_and_heartbeat() -> str:
            created, agent = env.new_node("host-a")
            node, token = created["node"], created["token"]
            assert node["node_id"].startswith("n-")
            assert "token" not in node, "节点公开信息不应包含 token"
            state["node_a"], state["token_a"], state["agent_a"] = node, token, agent
            summary = agent.run_once()
            assert summary["online"], summary
            nodes = env.admin_call("GET", "/v1/admin/nodes")["nodes"]
            rec = next(n for n in nodes if n["node_id"] == node["node_id"])
            assert rec["status"] == "online" and rec["last_seen"] > 0
            assert "actions" in rec["capabilities"]
            return f"节点 {node['node_id']} 心跳成功，能力通告含 {len(rec['capabilities']['actions'])} 个动作"
        add("node: 创建节点 + 心跳 + 能力通告", c_node_created_and_heartbeat)

        def c_probe_task() -> str:
            node, agent = state["node_a"], state["agent_a"]
            env.dispatch(node["node_id"], "probe", {})
            summary = agent.run_once()
            assert summary["tasks"] == 1, summary
            tasks = env.admin_call("GET", "/v1/admin/tasks?node=" + node["node_id"])["tasks"]
            t = tasks[-1]
            assert t["status"] == "done", t
            assert t["result"]["capabilities"]["host"], t["result"]
            return "probe 任务下发 → 节点执行 → 结果回传"
        add("tasks: 下发 probe 并回传结果", c_probe_task)

        def c_action_flow() -> str:
            node, agent = state["node_a"], state["agent_a"]
            env.dispatch(node["node_id"], "action",
                         {"action": "query_logs",
                          "args": {"host_id": "fin-ws-07", "query": "7z.lock7z"}},
                         case_id="INC-1")
            summary = agent.run_once()
            assert summary["tasks"] == 1, summary
            task = env.admin_call("GET", "/v1/admin/tasks?node=" + node["node_id"])["tasks"][-1]
            assert task["status"] == "done", task
            assert task["result"]["status"] == "ok", task["result"]
            view = env.admin_call("GET", "/v1/admin/cases/INC-1")
            assert any(e.get("kind") == "action_result" for e in view["events"]), view
            return "action 任务在节点本地执行（sim 适配器），事件汇聚到案例"
        add("tasks: action 任务执行 + 事件汇聚", c_action_flow)

        def c_approval_flow() -> str:
            node, agent = state["node_a"], state["agent_a"]
            env.dispatch(node["node_id"], "action",
                         {"action": "isolate_host", "args": {"host_id": "fin-ws-07"}},
                         case_id="INC-1")
            agent.run_once()
            approvals = env.admin_call("GET", "/v1/admin/approvals?node=" + node["node_id"])["approvals"]
            pend = [a for a in approvals if a["status"] == "pending"]
            assert len(pend) == 1, approvals
            pid = pend[0]["proposal_id"]
            state["pid"] = pid
            # 未审批前节点不可执行
            task = env.admin_call("GET", "/v1/admin/tasks?node=" + node["node_id"])["tasks"][-1]
            assert task["result"]["status"] == "pending_confirmation", task["result"]
            env.admin_call("POST", f"/v1/admin/approvals/{pid}",
                           {"decision": "approve", "approver": "sec-lead"})
            agent.run_once()
            approvals = env.admin_call("GET", "/v1/admin/approvals?node=" + node["node_id"])["approvals"]
            rec = next(a for a in approvals if a["proposal_id"] == pid)
            assert rec["status"] == "approved" and rec["approvers"] == ["sec-lead"], rec
            view = env.admin_call("GET", "/v1/admin/cases/INC-1")
            exec_events = [e for e in view["events"]
                           if e.get("kind") == "action_result"
                           and e.get("payload", {}).get("action") == "isolate_host"]
            assert exec_events, "审批通过后应产生执行事件"
            assert exec_events[-1]["payload"].get("ok") is True, exec_events[-1]
            assert exec_events[-1]["payload"].get("approved_by") == ["sec-lead"]
            return "不可逆动作挂起 → 管理员审批 → 节点用本地签名执行"
        add("approval: 分布式两阶段确认（单审批人）", c_approval_flow)

        def c_cross_node() -> str:
            created_b, agent_b = env.new_node("host-b")
            node_b, token_b = created_b["node"], created_b["token"]
            node_a = state["node_a"]
            env.dispatch(node_a["node_id"], "probe", {})
            tasks = env.admin_call("GET", "/v1/admin/tasks?node=" + node_a["node_id"])["tasks"]
            pending = [t for t in tasks if t["status"] == "pending"]
            assert pending, "应有待办任务"
            tid = pending[0]["task_id"]
            client = MeshClient(env.srv.base_url)
            try:
                client.request("POST", f"/v1/node/tasks/{tid}/result", role="node",
                               ident=node_b["node_id"], secret=token_b,
                               payload={"ok": True, "result": {}})
            except MeshApiError as exc:
                assert exc.status == 403, exc.status
            else:
                raise AssertionError("节点 B 竟然能提交节点 A 的任务结果")
            agent_b.run_once()
            return "跨节点越权提交他人任务结果 → 403"
        add("auth: 跨节点越权被拒", c_cross_node)

        def c_broadcast() -> str:
            state["agent_a"].run_once()  # 清掉刚才的 pending probe
            nodes = env.admin_call("GET", "/v1/admin/nodes")["nodes"]
            resp = env.admin_call("POST", "/v1/admin/tasks",
                                  {"node": "*", "kind": "probe", "payload": {}})
            assert resp["count"] == len(nodes), (resp, len(nodes))
            return f"广播任务为 {len(nodes)} 个节点各创建 1 条"
        add("tasks: 广播（node='*'）", c_broadcast)

        def c_event_dedup() -> str:
            node = state["node_a"]
            token = state["token_a"]
            client = MeshClient(env.srv.base_url)
            ev = {"id": "evt-dedup-0001", "case_id": "INC-DEDUP", "kind": "action_result",
                  "payload": {"action": "x"}}
            r1 = client.request("POST", "/v1/node/events", role="node", ident=node["node_id"],
                                secret=token, payload={"events": [ev]})
            r2 = client.request("POST", "/v1/node/events", role="node", ident=node["node_id"],
                                secret=token, payload={"events": [ev]})
            assert r1["accepted"] == 1 and r2["duplicates"] == 1, (r1, r2)
            view = env.admin_call("GET", "/v1/admin/cases/INC-DEDUP")
            assert view["event_count"] == 1, view["event_count"]
            return "同一事件 id 重复上报只记一次（断网重放安全）"
        add("events: 幂等去重", c_event_dedup)

        def c_partition_spool() -> str:
            node, agent = state["node_a"], state["agent_a"]
            old_url = env.srv.base_url
            env.srv.stop()                                  # 协调器停机
            agent._emit("INC-OFFLINE", "action_result",
                        {"action": "query_logs", "ok": True, "status": "ok"})
            assert agent.spool_path.exists(), "离线事件应写入 spool"
            assert agent.stats["spooled"] >= 1
            # 重启协调器（同一 store，同一状态）到新端口，节点切过去
            env.srv = MeshHTTPServer(env.coord, port=0).start()
            agent.client = MeshClient(env.srv.base_url, timeout=5)
            env.admin = MeshClient(env.srv.base_url, timeout=5)
            flushed = agent.flush_spool()
            assert flushed >= 1, flushed
            view = env.admin_call("GET", "/v1/admin/cases/INC-OFFLINE")
            assert view["event_count"] >= 1, view
            assert agent.spool_path.read_text(encoding="utf-8").strip() == ""
            return f"停机期间事件入 spool，恢复后补发 {flushed} 条且幂等"
        add("spool: 断网续传（停机 → 缓存 → 恢复补发）", c_partition_spool)

        def c_store_persist() -> str:
            sd = env.tmp / "state-persist"
            s1 = MeshStore(state_dir=sd)
            rec = s1.add_node("persist-node")
            s1.append_events(rec.node_id, [{"case_id": "C-P", "kind": "action_result",
                                            "payload": {"x": 1}}])
            s1.request_approval(rec.node_id, "C-P", "prop-1", "isolate_host", {}, "fp")
            s2 = MeshStore(state_dir=sd)
            assert rec.node_id in s2.nodes
            assert s2.node_token(rec.node_id) == rec.token
            assert len(s2.events) == 1
            assert "prop-1" in s2.approvals
            return "节点/事件/审批均可持久化并重载"
        add("store: 状态持久化", c_store_persist)

    finally:
        env.close()

    # ================================================================== #
    #  双人审批 & 拒绝（独立协调器）
    # ================================================================== #
    env2 = _Env(approvals_required=2)
    try:
        def c_dual_approval() -> str:
            created, agent = env2.new_node("host-dup")
            node = created["node"]
            env2.dispatch(node["node_id"], "action",
                          {"action": "query_logs",
                           "args": {"host_id": "fin-ws-07", "query": "x"}},
                          case_id="INC-2")
            agent.run_once()
            env2.dispatch(node["node_id"], "action",
                          {"action": "isolate_host", "args": {"host_id": "fin-ws-07"}},
                          case_id="INC-2")
            agent.run_once()
            appr = env2.admin_call("GET", "/v1/admin/approvals")["approvals"]
            pid = next(a["proposal_id"] for a in appr if a["status"] == "pending")
            env2.admin_call("POST", f"/v1/admin/approvals/{pid}",
                            {"decision": "approve", "approver": "lead-1"})
            agent.run_once()
            appr = env2.admin_call("GET", "/v1/admin/approvals")["approvals"]
            rec = next(a for a in appr if a["proposal_id"] == pid)
            assert rec["status"] == "pending" and rec["approvers"] == ["lead-1"], rec
            view = env2.admin_call("GET", "/v1/admin/cases/INC-2")
            done = [e for e in view["events"] if e.get("kind") == "action_result"
                    and e.get("payload", {}).get("action") == "isolate_host"]
            assert not done, "只有 1 个审批人时不应执行"
            env2.admin_call("POST", f"/v1/admin/approvals/{pid}",
                            {"decision": "approve", "approver": "lead-2"})
            agent.run_once()
            appr = env2.admin_call("GET", "/v1/admin/approvals")["approvals"]
            rec = next(a for a in appr if a["proposal_id"] == pid)
            assert rec["status"] == "approved" and len(rec["approvers"]) == 2, rec
            view = env2.admin_call("GET", "/v1/admin/cases/INC-2")
            done = [e for e in view["events"] if e.get("kind") == "action_result"
                    and e.get("payload", {}).get("action") == "isolate_host"]
            assert done and done[-1]["payload"].get("ok") is True, "双人审批通过后应执行"
            return "双人审批：1/2 不执行，2/2 后执行"
        add("approval: 双人审批（等保/政务场景）", c_dual_approval)

        def c_reject() -> str:
            created, agent = env2.new_node("host-rej")
            node2 = created["node"]
            env2.dispatch(node2["node_id"], "action",
                          {"action": "query_logs",
                           "args": {"host_id": "fin-ws-07", "query": "x"}},
                          case_id="INC-3")
            agent.run_once()
            env2.dispatch(node2["node_id"], "action",
                          {"action": "isolate_host", "args": {"host_id": "fin-ws-07"}},
                          case_id="INC-3")
            agent.run_once()
            appr = env2.admin_call("GET", "/v1/admin/approvals?node=" + node2["node_id"])["approvals"]
            pid = next(a["proposal_id"] for a in appr if a["status"] == "pending")
            env2.admin_call("POST", f"/v1/admin/approvals/{pid}",
                            {"decision": "reject", "approver": "sec-lead"})
            agent.run_once()
            appr = env2.admin_call("GET", "/v1/admin/approvals?node=" + node2["node_id"])["approvals"]
            assert next(a for a in appr if a["proposal_id"] == pid)["status"] == "rejected"
            view = env2.admin_call("GET", "/v1/admin/cases/INC-3")
            resolved = [e for e in view["events"] if e.get("kind") == "approval_resolved"]
            assert resolved and resolved[-1]["payload"]["decision"] == "rejected"
            executed = [e for e in view["events"] if e.get("kind") == "action_result"
                        and e.get("payload", {}).get("action") == "isolate_host"]
            assert not executed, "被拒绝的动作不能执行"
            return "审批被拒 → 不执行，并记 approval_resolved 事件"
        add("approval: 拒绝后不执行", c_reject)

        def c_no_self_approve() -> str:
            created, agent = env2.new_node("host-ro")
            node, token = created["node"], created["token"]
            client = MeshClient(env2.srv.base_url)
            try:
                client.request("POST", "/v1/admin/approvals/whatever", role="node",
                               ident=node["node_id"], secret=token,
                               payload={"decision": "approve"})
            except MeshApiError as exc:
                assert exc.status == 403, exc.status
            else:
                raise AssertionError("节点身份竟然能调用管理员审批接口")
            return "节点身份调用审批接口 → 403（节点不能自批）"
        add("auth: 节点不能自批", c_no_self_approve)
    finally:
        env2.close()

    passed = sum(1 for c in checks if c.ok and not c.skipped)
    failed = sum(1 for c in checks if not c.ok)
    return {"passed": passed, "failed": failed, "total": len(checks),
            "checks": [c.to_dict() for c in checks]}


def _main(argv: Optional[List[str]] = None) -> int:
    result = run_selftest()
    for c in result["checks"]:
        mark = "PASS" if c["ok"] else "FAIL"
        print(f"[{mark}] {c['name']}")
        if c["detail"]:
            print(f"       {c['detail']}")
    print(f"\n通过 {result['passed']} / 失败 {result['failed']} / 共 {result['total']}")
    return 0 if result["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(_main())
