#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""taskhub/selftest.py — 任务接受接口自检。

覆盖：AES-256-GCM NIST 向量、信封往返/篡改/重放/时间戳、来源判定与白名单、
本机 token 鉴权、非本机明文拒绝、非本机加密信封放行、非本机写类任务默认拒绝、
HTTP 端到端（health/401/manifest/status 任务/未知类型/幂等/轮询/取消）、审计落盘。
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from taskhub import aesgcm  # noqa: E402
from taskhub.auth import authenticate, classify_peer  # noqa: E402
from taskhub.config import TaskHubConfig  # noqa: E402
from taskhub.envelope import NonceCache, ReplayError, EnvelopeError, seal, unseal  # noqa: E402
from taskhub.server import make_server  # noqa: E402


def _req(base: str, method: str, path: str, body=None, headers=None):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(base + path, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}


def run_selftest() -> int:
    results = []

    def chk(name: str, cond: bool, detail: str = "") -> None:
        results.append((name, bool(cond), detail))
        mark = "PASS" if cond else "FAIL"
        print(f"  [{mark}] {name}" + (f" — {detail}" if (detail and not cond) else ""))

    token = secrets.token_hex(32)

    # ---- 1. AES-256-GCM
    chk("aesgcm NIST 向量 + 往返/篡改", aesgcm.selftest() == 3)

    # ---- 2. 信封
    msg = json.dumps({"task_id": "t-1", "kind": "status"}).encode()
    env = seal(token, msg, ts=int(time.time()))
    cache = NonceCache(64)
    chk("信封往返解密", unseal(token, env, nonce_cache=cache) == msg)
    try:
        unseal(token, env, nonce_cache=cache)
        chk("nonce 重放被拒", False)
    except ReplayError:
        chk("nonce 重放被拒", True)
    bad = dict(env)
    bad["ct"] = env["ct"][::-1]
    try:
        unseal(token, bad)
        chk("篡改密文被拒", False)
    except EnvelopeError:
        chk("篡改密文被拒", True)
    old = seal(token, msg, ts=int(time.time()) - 9999)
    try:
        unseal(token, old, max_skew=120)
        chk("过期时间戳被拒", False)
    except EnvelopeError:
        chk("过期时间戳被拒", True)

    # ---- 3. 来源判定 + 鉴权（纯函数）
    cfg = TaskHubConfig(allowed_hosts=["192.0.2.0/24"], allow_remote_write=False)
    chk("回环判定 local", classify_peer("127.0.0.1", cfg.allowed_hosts) == "local")
    chk("IPv4 映射的 IPv6 回环判定 local", classify_peer("::ffff:127.0.0.1", cfg.allowed_hosts) == "local")
    chk("白名单判定 whitelisted", classify_peer("192.0.2.55", cfg.allowed_hosts) == "whitelisted")
    chk("非白名单判定 denied", classify_peer("203.0.113.9", cfg.allowed_hosts) == "denied")

    body = json.dumps({"task_id": "t-1", "kind": "status"}).encode()
    a = authenticate(cfg, token, "127.0.0.1", {"X-Agent-Token": token}, body)
    chk("本机正确 token 放行", a.ok and a.mode == "local" and a.payload["kind"] == "status")
    a = authenticate(cfg, token, "127.0.0.1", {"X-Agent-Token": "wrong"}, body)
    chk("本机错误 token 拒绝", not a.ok and a.reason == "invalid_or_missing_token")
    a = authenticate(cfg, token, "192.0.2.55", {"X-Agent-Token": token}, body)
    chk("白名单主机用明文 token 被拒", not a.ok and a.reason == "remote_requires_encrypted_envelope")
    env_body = json.dumps(seal(token, body, ts=int(time.time()))).encode()
    nc = NonceCache(64)
    a = authenticate(cfg, token, "192.0.2.55", {"X-Agent-Envelope": "1"}, env_body, nc)
    chk("白名单主机加密信封放行", a.ok and a.mode == "remote-encrypted" and a.payload["task_id"] == "t-1")
    a = authenticate(cfg, token, "192.0.2.55", {"X-Agent-Envelope": "1"}, env_body, nc)
    chk("白名单主机重放被拒", not a.ok and a.reason.startswith("replay"))
    a = authenticate(cfg, token, "203.0.113.9", {"X-Agent-Envelope": "1"}, env_body, nc)
    chk("非白名单来源直接拒绝", not a.ok and a.reason == "peer_not_allowed")

    # ---- 4. HTTP 端到端
    tmp = Path(tempfile.mkdtemp(prefix="taskhub-selftest-"))
    srv_cfg = TaskHubConfig(
        bind_host="127.0.0.1", port=0, allowed_hosts=["192.0.2.0/24"],
        audit_path=str(tmp / "audit.jsonl"), task_log_path=str(tmp / "tasks.jsonl"),
        max_body_bytes=65536,
    )
    srv = make_server(srv_cfg, token=token, host="127.0.0.1", port=0, quiet=True)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    try:
        code, r = _req(base, "GET", "/api/agent/v1/health")
        chk("health 无需鉴权 200", code == 200 and r.get("ok") is True)

        code, r = _req(base, "GET", "/api/agent/v1/manifest")
        chk("无 token 访问 manifest 401", code == 401)

        hdr = {"X-Agent-Token": token}
        code, r = _req(base, "GET", "/api/agent/v1/manifest", headers=hdr)
        names = [k["name"] for k in r.get("kinds", [])] if isinstance(r, dict) else []
        chk("manifest 列出任务类型", code == 200 and "status" in names and "extract_payload" in names)

        unknown = {"task_id": "t-unknown", "kind": "rm_rf", "params": {}}
        code, r = _req(base, "POST", "/api/agent/v1/tasks", unknown, hdr)
        chk("未知任务类型 400", code == 400 and "unknown_kind" in r.get("error", ""))

        bad_id = {"task_id": "../../etc", "kind": "status", "params": {}}
        code, r = _req(base, "POST", "/api/agent/v1/tasks", bad_id, hdr)
        chk("非法 task_id 400", code == 400)

        bad_params = {"task_id": "t-param", "kind": "search", "params": {}}
        code, r = _req(base, "POST", "/api/agent/v1/tasks", bad_params, hdr)
        chk("缺参 400", code == 400)

        status_task = {"task_id": "oak-status-0001", "kind": "status", "params": {},
                       "scope_ref": "engagement-selftest", "issued_by": "oakridge"}
        code, r = _req(base, "POST", "/api/agent/v1/tasks", status_task, hdr)
        chk("status 任务被接受并执行", code == 200 and r.get("ok") is True and r.get("status") == "done",
            json.dumps(r, ensure_ascii=False)[:300])

        code, r2 = _req(base, "POST", "/api/agent/v1/tasks", status_task, hdr)
        chk("重复 task_id 幂等返回", code == 200 and r2.get("task_id") == "oak-status-0001")

        code, r = _req(base, "GET", "/api/agent/v1/tasks/oak-status-0001", headers=hdr)
        chk("轮询任务状态", code == 200 and r.get("status") == "done")

        code, r = _req(base, "GET", "/api/agent/v1/tasks", headers=hdr)
        chk("任务列表", code == 200 and any(t.get("task_id") == "oak-status-0001" for t in r.get("tasks", [])))

        code, r = _req(base, "POST", "/api/agent/v1/tasks/oak-status-0001/cancel", {}, hdr)
        chk("已完成任务取消保持终态", code == 200 and r.get("status") == "done")

        code, r = _req(base, "GET", "/api/agent/v1/tasks/no-such-task", headers=hdr)
        chk("未知任务 404", code == 404)

        # 非本机写类任务默认拒绝（直接经 dispatch 路径验证：白名单来源 + 加密信封）
        env_write = json.dumps(seal(token, json.dumps({
            "task_id": "remote-write-1", "kind": "contain_unblock", "params": {}, "scope_ref": "s",
        }).encode(), ts=int(time.time()))).encode()
        a = authenticate(srv_cfg, token, "192.0.2.55", {"X-Agent-Envelope": "1"}, env_write, srv.nonce_cache)
        from taskhub.handlers import BlockedError, dispatch
        try:
            dispatch("contain_unblock", {}, {"task_id": "remote-write-1"}, cfg=srv_cfg, mode=a.mode)
            chk("非本机写类任务默认 blocked", False)
        except BlockedError:
            chk("非本机写类任务默认 blocked", True)

        # 审计落盘：既有 allow 也有 deny
        audit_lines = [json.loads(x) for x in (tmp / "audit.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
        decisions = {x.get("decision") for x in audit_lines}
        chk("审计同时记录放行与拒绝", {"allow", "deny"} <= decisions, f"decisions={decisions}")
        chk("审计记录了拒绝原因", any(x.get("reason") == "invalid_or_missing_token" for x in audit_lines))
        chk("任务日志落盘", (tmp / "tasks.jsonl").exists() and "oak-status-0001" in (tmp / "tasks.jsonl").read_text(encoding="utf-8"))
    finally:
        srv.shutdown()
        srv.server_close()
        try:
            for p in tmp.glob("*"):
                p.unlink()
            tmp.rmdir()
        except OSError:
            pass

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\ntaskhub selftest: {passed}/{total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(run_selftest())
