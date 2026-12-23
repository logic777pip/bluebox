#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""firewall/selftest.py — 防火墙接口层 + 封禁管理器自检。

覆盖：spec 校验、句柄可逆、BlockManager（自动封禁门槛 / TTL / 回滚 / 保护对象 / 上限）、
netsh & iptables 的 argv 构造、http_api 后端（本地 mock HTTP）、注册表。
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List, Tuple

from firewall.base import (BlockResult, BlockSpec, FirewallBackend, available_backends,
                           decode_spec_handle, encode_spec_handle, make_backend,
                           rule_name, validate_spec)
from firewall.manager import BlockManager

__all__ = ["run_selftest"]


class _FakeBackend(FirewallBackend):
    name = "fake"

    def __init__(self, cfg: Dict[str, Any] | None = None) -> None:
        super().__init__(cfg)
        self.added: List[BlockSpec] = []
        self.removed: List[str] = []

    def health(self) -> Tuple[bool, str]:
        return True, ""

    def add(self, spec: BlockSpec) -> BlockResult:
        self.added.append(spec)
        return BlockResult(ok=True, action="add", backend=self.name, handle=rule_name(spec))

    def remove(self, handle: str) -> BlockResult:
        self.removed.append(handle)
        return BlockResult(ok=True, action="remove", backend=self.name, handle=handle)


def _mgr(tmp: Path, fb: _FakeBackend, **over: Any) -> BlockManager:
    cfg: Dict[str, Any] = {
        "backend": "plan", "auto_block": True, "min_score": 60,
        "default_ttl_seconds": 3600, "max_ttl_seconds": 86400,
        "max_active_rules": 50, "protected_ips": ["203.0.113.5"],
        "state_path": str(tmp / "blocks.json"),
        "audit_path": str(tmp / "audit.jsonl"),
    }
    cfg.update(over)
    return BlockManager(cfg, backend=fb, root=tmp)


def run_selftest() -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    def chk(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail)})

    # ---------------- 基础：校验 / 句柄 ---------------- #
    for bad in ("127.0.0.1", "0.0.0.0", "224.0.0.1"):
        try:
            validate_spec(BlockSpec(ip=bad))
            chk(f"validate 拒绝 {bad}", False, "没有抛异常")
        except ValueError:
            chk(f"validate 拒绝 {bad}", True)
    try:
        n = validate_spec(BlockSpec(ip="203.0.113.9", proto="tcp", port=4444))
        chk("validate 接受公网 IP+端口", n.ip == "203.0.113.9" and n.port == 4444)
    except ValueError as exc:
        chk("validate 接受公网 IP+端口", False, str(exc))
    try:
        validate_spec(BlockSpec(domain="evil.example"))
        chk("validate 接受域名", True)
    except ValueError as exc:
        chk("validate 接受域名", False, str(exc))
    chk("rule_name 稳定（含端口）",
        rule_name(BlockSpec(ip="203.0.113.9", proto="tcp", port=4444)) == "BT-Block-203.0.113.9_p4444",
        rule_name(BlockSpec(ip="203.0.113.9", proto="tcp", port=4444)))
    sp = BlockSpec(ip="203.0.113.9", direction="outbound", proto="tcp", port=4444)
    chk("encode/decode handle 可逆", decode_spec_handle(encode_spec_handle(sp)).ip == "203.0.113.9")

    # ---------------- BlockManager ---------------- #
    tmp = Path(tempfile.mkdtemp(prefix="bt-fw-"))

    fb = _FakeBackend()
    m = _mgr(tmp, fb, auto_block=False)
    r = m.block(ip="203.0.113.9", score=90)
    chk("auto_block=false → 拒绝且不调后端", (not r.ok) and len(fb.added) == 0, r.detail)

    fb = _FakeBackend()
    m = _mgr(tmp, fb, auto_block=True, min_score=60)
    r = m.block(ip="203.0.113.9", score=30)
    chk("分值低于门槛 → 拒绝且不调后端", (not r.ok) and len(fb.added) == 0, r.detail)

    r = m.block(ip="203.0.113.9", score=80, reason="test")
    chk("高置信 → 封禁成功并落状态/审计",
        r.ok and len(fb.added) == 1 and (tmp / "blocks.json").exists()
        and (tmp / "audit.jsonl").exists(), r.detail)
    chk("封禁状态含 handle", bool(m.status()["rules"]) and bool(m.status()["rules"][0]["handle"]),
        str(m.status()["rules"]))

    r2 = m.block(ip="203.0.113.9", score=80)
    chk("重复封禁 → 续期（幂等，不重复下规则）", r2.ok and len(fb.added) == 1, r2.detail)

    m2 = _mgr(tmp, fb, auto_block=True)
    gone = m2.expire_due(now=1e12)
    chk("TTL 到期 → expire_due 撤销", bool(gone) and "BT-Block-203.0.113.9" in fb.removed, str(gone))
    chk("过期后 active 清空", m2.status()["active"] == 0, str(m2.status()["active"]))

    fb2 = _FakeBackend()
    m3 = _mgr(tmp, fb2)
    m3.block(ip="203.0.113.10", score=90)
    chk("按 IP 回滚可行", m3.unblock("203.0.113.10").ok and fb2.removed, str(fb2.removed))

    r = m3.block(ip="203.0.113.5", score=90)
    chk("protected_ips → 拒绝封禁", not r.ok, r.detail)

    fb3 = _FakeBackend()
    m4 = _mgr(tmp, fb3, max_active_rules=1)
    m4.block(ip="203.0.113.11", score=90)
    r = m4.block(ip="203.0.113.12", score=90)
    chk("活跃规则达上限 → 拒绝", not r.ok, r.detail)

    fb4 = _FakeBackend()
    m5 = _mgr(tmp, fb4)
    br = m5.maybe_block_detection({"rule": "uncommon_outbound_port", "score": 70,
                                   "detail": "x", "evidence": {"dst_ip": "203.0.113.20"}})
    chk("maybe_block_detection：高分检测 → 封禁",
        bool(br) and br.ok and len(fb4.added) == 1, str(br and br.detail))
    chk("maybe_block_detection：低分不封",
        m5.maybe_block_detection({"rule": "x", "score": 10,
                                  "evidence": {"dst_ip": "203.0.113.21"}}) is None)

    # ---------------- 同目标累积打分 ---------------- #
    tmp_acc = Path(tempfile.mkdtemp(prefix="bt-fw-acc-"))
    fb5 = _FakeBackend()
    m6 = _mgr(tmp_acc, fb5)
    d_low = {"rule": "beacon_like", "score": 55, "detail": "x",
             "evidence": {"dst_ip": "203.0.113.30", "dst_port": 8443}}
    chk("累积：单条 55 不封", m6.maybe_block_detection(d_low) is None and not fb5.added)
    chk("累积：同一规则重复不叠加",
        m6.maybe_block_detection(d_low) is None and not fb5.added)
    r_sum = m6.maybe_block_detection({"rule": "uncommon_outbound_port", "score": 25,
                                      "detail": "y",
                                      "evidence": {"dst_ip": "203.0.113.30",
                                                   "dst_port": 8443}})
    chk("累积：不同弱规则叠到 80 → 封禁",
        bool(r_sum) and r_sum.ok and len(fb5.added) == 1, str(r_sum and r_sum.detail))
    rr = (m6.status().get("rules") or [{}])[0]
    chk("累积：分值=80 且原因带「同目标累积」",
        rr.get("score") == 80 and "同目标累积" in str(rr.get("reason")), str(rr))
    m6b = _mgr(tmp_acc, _FakeBackend(), cumulate=False)
    chk("累积：cumulate=false 时单条 55 仍不封",
        m6b.maybe_block_detection(d_low) is None)

    # ---------------- 后端：netsh argparse ---------------- #
    from firewall.backends.netsh import NetshBackend  # noqa: PLC0415
    cap: List[List[str]] = []

    def fake_run(argv: List[str], timeout: float = 20.0) -> Tuple[int, str]:
        cap.append(list(argv))
        return 0, "Ok."

    nb = NetshBackend({"runner": fake_run, "netsh_path": "netsh"})
    res = nb.add(BlockSpec(ip="203.0.113.9", direction="outbound"))
    ok = res.ok and cap and all(t in cap[-1] for t in (
        "advfirewall", "firewall", "add", "rule", "name=BT-Block-203.0.113.9",
        "dir=out", "action=block", "remoteip=203.0.113.9"))
    chk("netsh 后端：argv 正确（add dir=out）", bool(ok), str(cap[-1] if cap else None))
    cap.clear()
    nb.remove("BT-Block-203.0.113.9")
    chk("netsh 后端：remove 传 delete rule",
        bool(cap) and "delete" in cap[0] and any("name=BT-Block-203.0.113.9" in t for t in cap[0]),
        str(cap[0] if cap else None))

    # ---------------- 后端：iptables argparse ---------------- #
    from firewall.backends.iptables import IptablesBackend  # noqa: PLC0415
    cap2: List[List[str]] = []

    def fake_run2(argv: List[str], timeout: float = 20.0) -> Tuple[int, str]:
        cap2.append(list(argv))
        return 0, ""

    ib = IptablesBackend({"runner": fake_run2})
    res = ib.add(BlockSpec(ip="203.0.113.9", direction="outbound", proto="tcp", port=4444))
    toks = cap2[-1] if cap2 else []
    ok = res.ok and "-I" in toks and "OUTPUT" in toks and "-d" in toks \
        and "203.0.113.9" in toks and "--dport" in toks and "DROP" in toks
    chk("iptables 后端：argv 正确（-I OUTPUT -d ... DROP）", bool(ok), str(toks))
    cap2.clear()
    ib.remove(res.handle)
    chk("iptables 后端：remove 用 -D", bool(cap2) and "-D" in cap2[0], str(cap2[0] if cap2 else None))

    # ---------------- 后端：http_api（本地 mock） ---------------- #
    calls: List[Tuple[str, str]] = []

    class _H(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"OK")
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            ln = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(ln).decode("utf-8", "replace")
            calls.append((self.path, body))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if self.path == "/block":
                self.wfile.write(json.dumps({"ok": True, "handle": "h-1"}).encode())
            else:
                self.wfile.write(json.dumps({"ok": True}).encode())

        def log_message(self, *a: Any) -> None:
            pass

    srv = HTTPServer(("127.0.0.1", 0), _H)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        from firewall.backends.http_api import HttpApiBackend  # noqa: PLC0415
        os.environ["BT_FW_API_KEY"] = "testkey"
        hb = HttpApiBackend({"base_url": f"http://127.0.0.1:{srv.server_port}",
                             "api_key_env": "BT_FW_API_KEY"})
        ok_h, why_h = hb.health()
        res_h = hb.add(BlockSpec(ip="203.0.113.9", reason="t"))
        res_r = hb.remove(res_h.handle)
        chk("http_api 后端：health/add/remove 全流程",
            ok_h and res_h.ok and res_r.ok and res_h.handle == "h-1"
            and any(p == "/block" for p, _ in calls) and any(p == "/unblock" for p, _ in calls),
            f"health={ok_h} {why_h} add={res_h.ok} rm={res_r.ok} calls={[c[0] for c in calls]}")
        chk("http_api：block 请求体含 ip",
            any('"ip": "203.0.113.9"' in b for p, b in calls if p == "/block"),
            str(calls[:1]))
    finally:
        srv.shutdown()
        srv.server_close()

    # ---------------- 注册表 ---------------- #
    names = available_backends()
    chk("注册表含 6 个内置后端",
        all(x in names for x in ("plan", "netsh", "iptables", "nftables", "ufw", "http_api")),
        str(names))
    try:
        make_backend("no_such_backend")
        chk("未知后端 → ValueError", False, "没抛")
    except ValueError:
        chk("未知后端 → ValueError", True)

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {"passed": passed, "failed": failed, "total": len(checks), "checks": checks}


if __name__ == "__main__":
    import sys  # noqa: PLC0415
    r = run_selftest()
    print(json.dumps(r, ensure_ascii=False, indent=2))
    sys.exit(0 if r["failed"] == 0 else 1)
