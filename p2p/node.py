#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""p2p/node.py — 无中心 P2P 节点：HTTP 反熵同步 + gossip 循环。

拓扑：**没有协调器**。每个节点
  * 起一个 HTTP 服务（`POST /v1/p2p/sync`，`GET /v1/p2p/health`）；
  * 有一份自己配置的 peers 列表（node_id / url / 共享 secret）；
  * 周期性地与每个 peer 做一次「全量对账」：交换各自全部记录 → 各自求并（grow-only）→
    最终所有节点收敛到同一集合。

鉴权（与 mesh 同款 HMAC 方案）：
  X-P2P-Node / X-P2P-Ts / X-P2P-Nonce / X-P2P-Sig（HMAC-SHA256 over method|path|ts|nonce|body）
  → 时钟偏移 ±120s；nonce 5 分钟内不得重放；未知节点直接 401。

「动作执行」的联动方式：收到 **别的主机** 发来的 `action` 记录（block_ip / block_domain）
时，调用 action_handler（生产里就是 `firewall.BlockManager`）在本机也执行一遍；
自己发出的 action 不会回放（origin == 本节点）。
"""

from __future__ import annotations

import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from p2p.records import make_action, make_host_state, make_ioc, sign, verify_sig
from p2p.store import GossipStore

__all__ = ["Peer", "PeerNode"]

CLOCK_SKEW = 120.0          # 允许的时钟偏移（秒）
NONCE_TTL = 300.0           # nonce 记忆时长（秒）—— 期间同 nonce 视为重放
SYNC_PATH = "/v1/p2p/sync"
HEALTH_PATH = "/v1/p2p/health"


@dataclass
class Peer:
    node_id: str
    url: str
    secret: str


class PeerNode:
    def __init__(self, node_id: str, *, secret: Optional[str] = None,
                 peers: Optional[List[Peer]] = None,
                 store: Optional[GossipStore] = None,
                 host: str = "127.0.0.1", port: int = 0,
                 gossip_interval: float = 15.0) -> None:
        self.node_id = str(node_id)
        self.secret = secret or secrets.token_hex(16)
        self.peers: Dict[str, Peer] = {p.node_id: p for p in (peers or [])}
        self.store = store if store is not None else GossipStore()
        self.host = host
        self.port = int(port)
        self.gossip_interval = float(gossip_interval)
        self.action_handler: Optional[Callable[[Dict[str, Any]], None]] = None
        self._nonces: Dict[str, float] = {}
        self._applied_actions: Set[str] = set()
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

    # ------------------------------------------------------------------ #
    #  HTTP 服务端
    # ------------------------------------------------------------------ #
    def start_server(self) -> int:
        node = self

        class _H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:  # 静默
                pass

            def _send(self, code: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except Exception:  # noqa: BLE001
                    pass

            def do_GET(self) -> None:  # noqa: N802
                if self.path == HEALTH_PATH:
                    self._send(200, {"ok": True, "node": node.node_id,
                                     "records": len(node.store)})
                else:
                    self._send(404, {"ok": False, "error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                if self.path != SYNC_PATH:
                    self._send(404, {"ok": False, "error": "not found"})
                    return
                ln = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(ln) if ln else b""
                code, payload = node.handle_sync(self.headers, body)
                self._send(code, payload)

        self._server = ThreadingHTTPServer((self.host, self.port), _H)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        daemon=True, name=f"p2p-{self.node_id}")
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._stop.set()
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:  # noqa: BLE001
                pass
            self._server = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    # ------------------------------------------------------------------ #
    #  鉴权 / 处理同步请求
    # ------------------------------------------------------------------ #
    def _auth(self, headers: Any, body: bytes) -> Tuple[bool, str]:
        node_id = str(headers.get("X-P2P-Node") or "")
        ts_s = str(headers.get("X-P2P-Ts") or "")
        nonce = str(headers.get("X-P2P-Nonce") or "")
        sig = str(headers.get("X-P2P-Sig") or "")
        if not node_id or node_id not in self.peers:
            return False, "unknown node"
        try:
            ts = int(ts_s)
        except ValueError:
            return False, "bad ts"
        if abs(time.time() - ts) > CLOCK_SKEW:
            return False, "clock skew"
        if not nonce:
            return False, "missing nonce"
        now = time.time()
        self._nonces = {k: v for k, v in self._nonces.items() if now - v < NONCE_TTL}
        if nonce in self._nonces:
            return False, "replay"
        if not verify_sig(self.peers[node_id].secret, "POST", SYNC_PATH, ts, nonce, body, sig):
            return False, "bad signature"
        self._nonces[nonce] = now
        return True, ""

    def _dispatch_new(self, recs: List[Dict[str, Any]]) -> None:
        """新到的记录 → 若是别的主机发的 action 就本地执行一遍。"""
        for rec in recs:
            if rec.get("kind") != "action":
                continue
            if rec.get("origin") == self.node_id:
                continue
            rid = str(rec.get("id") or "")
            if rid in self._applied_actions:
                continue
            self._applied_actions.add(rid)
            if self.action_handler is not None:
                try:
                    self.action_handler(rec)
                except Exception:  # noqa: BLE001
                    pass

    def handle_sync(self, headers: Any, body: bytes) -> Tuple[int, Dict[str, Any]]:
        ok, why = self._auth(headers, body)
        if not ok:
            return 401, {"ok": False, "error": why}
        try:
            payload = json.loads(body.decode("utf-8") or "{}")
        except Exception:  # noqa: BLE001
            return 400, {"ok": False, "error": "bad json"}
        incoming = payload.get("records") if isinstance(payload, dict) else None
        before = {r["id"] for r in self.store.all()}
        accepted = self.store.add_many(incoming or [])
        new_recs = [r for r in self.store.all() if r["id"] not in before]
        self._dispatch_new(new_recs)
        if accepted:
            self.store.save()
        return 200, {"ok": True, "node": self.node_id, "accepted": accepted,
                     "records": self.store.all()}

    # ------------------------------------------------------------------ #
    #  客户端：同步一个 peer
    # ------------------------------------------------------------------ #
    def _post_sync(self, peer: Peer, body: bytes, timeout: float = 5.0) -> Optional[Dict[str, Any]]:
        ts = int(time.time())
        nonce = secrets.token_hex(8)
        sig = sign(peer.secret, "POST", SYNC_PATH, ts, nonce, body)
        headers = {
            "Content-Type": "application/json",
            "X-P2P-Node": self.node_id,
            "X-P2P-Ts": str(ts),
            "X-P2P-Nonce": nonce,
            "X-P2P-Sig": sig,
        }
        req = urllib.request.Request(peer.url.rstrip("/") + SYNC_PATH,
                                     data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError:
            return None
        except Exception:  # noqa: BLE001
            return None

    def sync_with(self, peer: Peer, timeout: float = 5.0) -> Optional[Dict[str, Any]]:
        """与一个 peer 做一次全量对账（发送自己的全部记录，合并对端的）。"""
        body = json.dumps({"records": self.store.all()}, ensure_ascii=False).encode("utf-8")
        data = self._post_sync(peer, body, timeout=timeout)
        if not isinstance(data, dict) or not data.get("ok"):
            return None
        before = {r["id"] for r in self.store.all()}
        self.store.add_many(data.get("records") or [])
        new_recs = [r for r in self.store.all() if r["id"] not in before]
        self._dispatch_new(new_recs)
        if new_recs:
            self.store.save()
        return {"peer": peer.node_id, "accepted": int(data.get("accepted") or 0),
                "got": len(data.get("records") or []), "new": len(new_recs)}

    def gossip_once(self, timeout: float = 5.0) -> List[Dict[str, Any]]:
        return [r for r in (self.sync_with(p, timeout=timeout) for p in self.peers.values())
                if r is not None]

    def run_forever(self, *, stop_event: Optional[threading.Event] = None,
                    interval: Optional[float] = None) -> None:
        ev = stop_event or self._stop
        iv = float(interval if interval is not None else self.gossip_interval)
        while not ev.is_set():
            try:
                self.gossip_once()
            except Exception:  # noqa: BLE001
                pass
            ev.wait(iv)

    # ------------------------------------------------------------------ #
    #  本地产出记录
    # ------------------------------------------------------------------ #
    def emit_ioc(self, ioc_type: str, value: str, *, confidence: int = 80) -> Dict[str, Any]:
        rec = make_ioc(ioc_type, value, self.node_id, confidence=confidence)
        self.store.add(rec)
        self.store.save()
        return rec

    def emit_host_state(self, host_id: str, status: str, *, detail: str = "") -> Dict[str, Any]:
        rec = make_host_state(host_id, status, self.node_id, detail=detail)
        self.store.add(rec)
        self.store.save()
        return rec

    def emit_action(self, action: str, target: str, *, ttl_seconds: int = 3600,
                    reason: str = "") -> Dict[str, Any]:
        rec = make_action(action, target, self.node_id, ttl_seconds=ttl_seconds, reason=reason)
        self.store.add(rec)
        self.store.save()
        return rec

    # ------------------------------------------------------------------ #
    #  与其它模块的接线
    # ------------------------------------------------------------------ #
    def attach_firewall(self, manager: Any) -> None:
        """把「收到别的主机的 action 记录」接到本机的 BlockManager 上。"""
        def _apply(rec: Dict[str, Any]) -> None:
            act = str(rec.get("action") or "")
            target = str(rec.get("target") or "")
            ttl = int(rec.get("ttl_seconds") or 0) or None
            reason = f"p2p:{rec.get('origin')}: {rec.get('reason', '')}"[:200]
            if act == "block_ip" and target:
                manager.block(ip=target, ttl_seconds=ttl, score=100, source="p2p",
                              reason=reason, force=True)
            elif act == "block_domain" and target:
                manager.block(domain=target, ttl_seconds=ttl, score=100, source="p2p",
                              reason=reason, force=True)
        self.action_handler = _apply

    def as_intel(self) -> Any:
        """返回一个可给 ids.IdsEngine(intel=...) 用的 IOC 视图（duck-typed）。"""
        iocs = self.store.iocs()
        try:
            from ids.engine import IocMemory  # noqa: PLC0415
            mem = IocMemory()
            mem.ips = set(iocs["ips"])
            mem.domains = set(iocs["domains"])
            return mem
        except Exception:  # noqa: BLE001
            class _View:
                def __init__(self, ips: Set[str], doms: Set[str]) -> None:
                    self.ips, self.domains = ips, doms

                def is_malicious_ip(self, ip: str) -> bool:
                    return ip in self.ips

                def is_malicious_domain(self, d: str) -> bool:
                    d = (d or "").strip().lower().strip(".")
                    return d in self.domains or any(d.endswith("." + x) for x in self.domains)

            return _View(iocs["ips"], iocs["domains"])

    # ------------------------------------------------------------------ #
    def status(self) -> Dict[str, Any]:
        return {"node_id": self.node_id, "url": self.url,
                "peers": [{"node_id": p.node_id, "url": p.url} for p in self.peers.values()],
                "records": self.store.summary(),
                "host_states": {k: {"status": v.get("status"), "ts": v.get("ts")}
                                for k, v in self.store.host_states().items()}}
