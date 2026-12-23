#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/smoke_host_defense.py — 端到端冒烟：IDS → 自动封禁 → P2P 联动 → 对端也封禁。

场景（两主机，进程内两个 P2P 节点；用 FakeBackend 代替真防火墙，不碰系统）：
    host-a 发现 IOC  ──gossip──▶  host-b 的 ids 引擎（intel 来自 p2p）
                                      │ 命中 ioc_match(80)
                                      ▼
                                host-b BlockManager 自动封禁（高置信 + TTL）
                                      │ on_block → emit_action
                                      ▼
                                gossip ──▶ host-a 收到 action → 本地也封禁
                                      │
                                host_state 也同步（host-b=compromised）

跑法： python tools/smoke_host_defense.py   （退出码 0 = 全过）
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from firewall.base import BlockResult, BlockSpec, FirewallBackend, rule_name  # noqa: E402
from firewall.manager import BlockManager  # noqa: E402
from ids.engine import IdsEngine  # noqa: E402
from ids.packets import ParsedPacket  # noqa: E402
from p2p.node import Peer, PeerNode  # noqa: E402
from p2p.store import GossipStore  # noqa: E402


class _FakeBackend(FirewallBackend):
    name = "fake"

    def __init__(self, cfg=None):
        super().__init__(cfg)
        self.added = []
        self.removed = []

    def health(self):
        return True, ""

    def add(self, spec: BlockSpec) -> BlockResult:
        self.added.append(spec)
        return BlockResult(ok=True, action="add", backend=self.name, handle=rule_name(spec))

    def remove(self, handle: str) -> BlockResult:
        self.removed.append(handle)
        return BlockResult(ok=True, action="remove", backend=self.name, handle=handle)


def _mgr(base: Path, fb: _FakeBackend) -> BlockManager:
    cfg = {"backend": "plan", "auto_block": True, "min_score": 60,
           "default_ttl_seconds": 600, "max_ttl_seconds": 3600,
           "max_active_rules": 50, "protected_ips": ["203.0.113.5"],
           "state_path": str(base / "fw.json"),
           "audit_path": str(base / "fw.jsonl")}
    return BlockManager(cfg, backend=fb, root=base)


def main() -> int:
    checks = []

    def chk(name, ok, detail=""):
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail)})

    tmp = Path(tempfile.mkdtemp(prefix="bt-smoke-hd-"))

    # ---- 两台主机：各自的防火墙后端 + BlockManager + P2P 节点 ----
    fa, fb = _FakeBackend(), _FakeBackend()
    ma, mb = _mgr(tmp / "a", fa), _mgr(tmp / "b", fb)
    (tmp / "a").mkdir(parents=True, exist_ok=True)
    (tmp / "b").mkdir(parents=True, exist_ok=True)
    na = PeerNode("host-a", store=GossipStore(tmp / "a" / "p2p.json"))
    nb = PeerNode("host-b", store=GossipStore(tmp / "b" / "p2p.json"))
    na.start_server()
    nb.start_server()
    sec = "smoke-shared-secret"
    na.peers = {"host-b": Peer("host-b", nb.url, sec)}
    nb.peers = {"host-a": Peer("host-a", na.url, sec)}
    try:
        # 双方的「收到对端 action 就在本地执行」
        na.attach_firewall(ma)
        nb.attach_firewall(mb)
        # host-b 的封禁通过 on_block 广播给 P2P（source=='p2p' 时不广播，防循环）
        mb.on_block = lambda rec: nb.emit_action(
            "block_ip", rec["ip"], ttl_seconds=int(rec.get("ttl_seconds") or 600),
            reason=str(rec.get("reason") or "")[:120])

        # 1) host-a 发现 IOC 并同步
        na.emit_ioc("ip", "203.0.113.77", confidence=95)
        na.gossip_once()
        chk("① IOC 经 gossip 到达 host-b",
            "203.0.113.77" in nb.store.iocs()["ips"], str(nb.store.iocs()))

        # 2) host-b 的 ids 引擎（intel 来自 p2p）看到外连包 → ioc_match
        eng = IdsEngine(cfg={"allow_domains": []}, intel=nb.as_intel())
        eng.feed(ParsedPacket(ts=time.time(), src_ip="10.0.2.15", dst_ip="203.0.113.77",
                              src_port=50000, dst_port=443, proto="TCP", length=60))
        dets = eng.evaluate()
        hit = next((d for d in dets if d.rule == "ioc_match"), None)
        chk("② ids 引擎命中 ioc_match（score>=60）",
            hit is not None and hit.score >= 60, str([d.rule for d in dets]))

        # 3) host-b 自动封禁（高置信 + TTL）
        res = mb.maybe_block_detection(hit.to_dict()) if hit is not None else None
        chk("③ host-b 自动封禁成功（FakeBackend 收到 add）",
            bool(res and res.ok) and len(fb.added) == 1,
            str(res.detail if res else None))
        rules = mb.status().get("rules") or []
        chk("③b host-b 的封禁记录带 TTL",
            bool(rules) and float(rules[0].get("expires_in") or 0) > 0, str(rules))
        chk("③c on_block 产生了 action 记录（准备广播）",
            any(r.get("kind") == "action" for r in nb.store.all()),
            str(nb.store.summary()))

        # 4) gossip → host-a 收到 action 并在本机也封禁
        nb.gossip_once()
        chk("④ host-a 收到 action 并在本地也封禁",
            len(fa.added) == 1 and fa.added[0].ip == "203.0.113.77",
            str([s.ip for s in fa.added]))
        chk("④b host-a 的封禁来源标记为 p2p",
            any(r.get("source") == "p2p" for r in (ma.status().get("rules") or [])),
            str(ma.status().get("rules")))

        # 5) 入侵状态同步
        na.emit_host_state("host-b", "compromised", detail="ioc egress")
        na.gossip_once()
        st = nb.store.host_states().get("host-b") or {}
        chk("⑤ 入侵状态 host-b=compromised 已同步", st.get("status") == "compromised", str(st))

        # 6) TTL 到期 → 两端都能自动撤销
        mb.expire_due(now=time.time() + 10_000)
        ma.expire_due(now=time.time() + 10_000)
        chk("⑥ TTL 到期：host-b 撤销", len(fb.removed) >= 1, str(fb.removed))
        chk("⑥b TTL 到期：host-a 也撤销", len(fa.removed) >= 1, str(fa.removed))
    finally:
        na.stop()
        nb.stop()

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    out = {"passed": passed, "failed": failed, "total": len(checks), "checks": checks}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
