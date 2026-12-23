#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""p2p/selftest.py — 三节点进程内收敛测试（去中心化 gossip，无协调器）。

验证点：HTTP 可达、IOC 经 gossip 传播、host_state LWW、action 在远端本地执行、
自己发的 action 不回放、401（未知节点 / 错签名 / 重放）、store 幂等与 id 校验、持久化。
"""

from __future__ import annotations

import json
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Tuple

from p2p.node import Peer, PeerNode
from p2p.records import make_host_state, sign
from p2p.store import GossipStore

__all__ = ["run_selftest"]


class _FakeMgr:
    def __init__(self) -> None:
        self.calls: List[Tuple[str, str, Dict[str, Any]]] = []

    def block(self, ip: str = "", domain: str = "", **kw: Any) -> Any:
        self.calls.append((ip, domain, kw))
        return None


def _post(url: str, body: bytes, headers: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return int(r.status), json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        try:
            payload = json.loads(exc.read().decode("utf-8") or "{}")
        except Exception:  # noqa: BLE001
            payload = {}
        return int(exc.code), payload
    except Exception as exc:  # noqa: BLE001
        return 0, {"error": str(exc)}


def run_selftest() -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    def chk(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail)})

    tmp = Path(tempfile.mkdtemp(prefix="bt-p2p-"))
    a = PeerNode("node-a", store=GossipStore(tmp / "a.json"))
    b = PeerNode("node-b", store=GossipStore(tmp / "b.json"))
    c = PeerNode("node-c", store=GossipStore(tmp / "c.json"))
    a.start_server()
    b.start_server()
    c.start_server()
    s_ab, s_ac, s_bc = "sec-ab", "sec-ac", "sec-bc"
    a.peers = {"node-b": Peer("node-b", b.url, s_ab), "node-c": Peer("node-c", c.url, s_ac)}
    b.peers = {"node-a": Peer("node-a", a.url, s_ab), "node-c": Peer("node-c", c.url, s_bc)}
    c.peers = {"node-a": Peer("node-a", a.url, s_ac), "node-b": Peer("node-b", b.url, s_bc)}

    try:
        # ---- 服务可达 ---- #
        with urllib.request.urlopen(a.url + "/v1/p2p/health", timeout=5) as r:
            h = json.loads(r.read().decode("utf-8"))
        chk("节点 HTTP 服务可达（/health）", h.get("ok") is True and h.get("node") == "node-a",
            str(h))

        # ---- IOC 传播 ---- #
        a.emit_ioc("ip", "203.0.113.77", confidence=90)
        res = a.sync_with(a.peers["node-b"])
        chk("a → b：IOC 到达 b", bool(res) and "203.0.113.77" in b.store.iocs()["ips"],
            str(res))
        b.gossip_once()
        chk("b → c：IOC 继续传播到 c", "203.0.113.77" in c.store.iocs()["ips"],
            str(c.store.iocs()))

        # ---- host_state LWW ---- #
        a.store.add(make_host_state("host-1", "compromised", "node-a", ts=1000.0))
        a.gossip_once()
        b.gossip_once()
        c.store.add(make_host_state("host-1", "clean", "node-c", ts=2000.0))
        c.gossip_once()
        st_b = b.store.host_states()
        chk("host_state LWW：更新的 clean 覆盖 compromised",
            (st_b.get("host-1") or {}).get("status") == "clean", str(st_b.get("host-1")))

        # ---- action 在远端本地执行 ---- #
        fm = _FakeMgr()
        b.attach_firewall(fm)
        a.emit_action("block_ip", "203.0.113.77", ttl_seconds=600, reason="c2 egress")
        a.gossip_once()
        chk("action 记录 → b 本地执行（挂到 firewall.BlockManager）",
            any(ip == "203.0.113.77" for ip, _, _ in fm.calls), str(fm.calls))

        fa = _FakeMgr()
        a.attach_firewall(fa)
        a.emit_action("block_ip", "203.0.113.88")
        a.gossip_once()
        chk("自己发的 action 不在本机回放", len(fa.calls) == 0, str(fa.calls))

        # ---- 收敛 ---- #
        for _ in range(3):
            for n in (a, b, c):
                n.gossip_once()
        sizes = {n.node_id: len(n.store) for n in (a, b, c)}
        chk("三节点最终收敛到同一记录数", len(set(sizes.values())) == 1, str(sizes))

        # ---- 鉴权 / 重放 ---- #
        st, _ = _post(a.url + "/v1/p2p/sync", b"{}",
                      {"Content-Type": "application/json", "X-P2P-Node": "mallory",
                       "X-P2P-Ts": str(int(time.time())), "X-P2P-Nonce": "n1",
                       "X-P2P-Sig": "0" * 64})
        chk("未知节点 → 401", st == 401, str(st))

        body = b"{}"
        ts = int(time.time())
        nonce = "nonce-replay-1"
        bad_sig = sign("wrong-secret", "POST", "/v1/p2p/sync", ts, nonce, body)
        st, _ = _post(a.url + "/v1/p2p/sync", body,
                      {"Content-Type": "application/json", "X-P2P-Node": "node-b",
                       "X-P2P-Ts": str(ts), "X-P2P-Nonce": nonce, "X-P2P-Sig": bad_sig})
        chk("错误签名 → 401", st == 401, str(st))

        good = sign(s_ab, "POST", "/v1/p2p/sync", ts, nonce, body)
        hdr = {"Content-Type": "application/json", "X-P2P-Node": "node-b",
               "X-P2P-Ts": str(ts), "X-P2P-Nonce": nonce, "X-P2P-Sig": good}
        st1, _ = _post(a.url + "/v1/p2p/sync", body, hdr)
        st2, _ = _post(a.url + "/v1/p2p/sync", body, hdr)
        chk("重放同一 nonce → 第二次 401", st1 == 200 and st2 == 401, f"{st1},{st2}")

        # ---- store 幂等 / id 校验 / 持久化 ---- #
        rec = a.emit_ioc("domain", "evil-c2.test")
        chk("store 幂等：重复 add 返回 False", a.store.add(rec) is False)
        tampered = dict(rec, id="deadbeef" * 3)
        chk("被篡改 id 的记录会被拒绝", b.store.add(tampered) is False)

        a.store.save()
        reloaded = GossipStore(tmp / "a.json")
        chk("store 持久化后重载一致", len(reloaded) == len(a.store),
            f"{len(reloaded)} vs {len(a.store)}")

        # ---- 与 ids 的接口（duck-typed） ---- #
        view = a.as_intel()
        chk("as_intel() 可被 ids 使用（is_malicious_ip/domain）",
            view.is_malicious_ip("203.0.113.77") and view.is_malicious_domain("evil-c2.test"),
            str(a.store.iocs()))
    finally:
        for n in (a, b, c):
            n.stop()

    passed = sum(1 for x in checks if x["ok"])
    failed = len(checks) - passed
    return {"passed": passed, "failed": failed, "total": len(checks), "checks": checks}


if __name__ == "__main__":
    import sys  # noqa: PLC0415
    r = run_selftest()
    print(json.dumps(r, ensure_ascii=False, indent=2))
    sys.exit(0 if r["failed"] == 0 else 1)
