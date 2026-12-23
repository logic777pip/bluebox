#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ids/flows.py — flow 聚合与特征（供 detectors 使用）。

比 net_sensor 的「连接快照」多一层：**包级**的字节数/包数/时间序列/域名/SNI/UA，
用来做「行为/统计」类通用判据（周期信标、端口扫描、外传体积、DGA、DNS 隧道……）。

不重组 TCP；每条 flow 以「第一个包的方向」为正向（出向）。
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from ids.packets import ParsedPacket

__all__ = ["Flow", "FlowTable", "HISTORY_LIMIT"]

HISTORY_LIMIT = 64        # 每 flow 保留的连接时间戳上限（够算周期性）


@dataclass
class Flow:
    proto: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    first_ts: float = 0.0
    last_ts: float = 0.0
    packets: int = 0
    bytes_out: int = 0
    bytes_in: int = 0
    conns: List[float] = field(default_factory=list)   # 连接发起时间（SYN / UDP 首包）
    dns_names: List[str] = field(default_factory=list)
    dns_qtype: int = 0
    snis: List[str] = field(default_factory=list)
    tls_hellos: int = 0
    http_hosts: List[str] = field(default_factory=list)
    http_uas: List[str] = field(default_factory=list)
    http_methods: List[str] = field(default_factory=list)
    max_payload: int = 0

    # -- 派生 -- #
    @property
    def key(self) -> Tuple[str, str, int, str, int]:
        return (self.proto, self.src_ip, self.src_port, self.dst_ip, self.dst_port)

    @property
    def duration(self) -> float:
        return max(0.0, self.last_ts - self.first_ts)

    @property
    def n_conns(self) -> int:
        return len(self.conns)

    def add_conn(self, ts: float, gap: float = 1.0) -> None:
        """记录一次连接发起；1s 内的重复（SYN 重传）不重复计。"""
        if not self.conns or ts - self.conns[-1] >= gap:
            self.conns.append(ts)
            if len(self.conns) > HISTORY_LIMIT:
                del self.conns[0: len(self.conns) - HISTORY_LIMIT]

    def to_dict(self) -> dict:
        return {
            "proto": self.proto, "src": f"{self.src_ip}:{self.src_port}",
            "dst": f"{self.dst_ip}:{self.dst_port}",
            "packets": self.packets, "bytes_out": self.bytes_out,
            "bytes_in": self.bytes_in, "conns": len(self.conns),
            "duration": round(self.duration, 1),
            "dns": list(self.dns_names[:5]), "sni": list(self.snis[:3]),
            "http_host": list(self.http_hosts[:3]),
        }


class FlowTable:
    """按「双向规范化」的 5 元组聚合 flow。"""

    def __init__(self, *, idle_timeout: float = 300.0, max_flows: int = 20000) -> None:
        self.idle_timeout = float(idle_timeout)
        self.max_flows = int(max_flows)
        self._flows: Dict[Tuple, Flow] = {}

    def __len__(self) -> int:
        return len(self._flows)

    def add(self, pkt: ParsedPacket) -> Optional[Flow]:
        """把一个解析后的包并入 flow。"""
        a = (pkt.src_ip, pkt.src_port)
        b = (pkt.dst_ip, pkt.dst_port)
        ckey = (pkt.proto, ) + tuple(sorted((a, b)))
        fl = self._flows.get(ckey)
        if fl is None:
            if len(self._flows) >= self.max_flows:
                self.prune(now=time.time(), force=True)
            fl = Flow(proto=pkt.proto, src_ip=pkt.src_ip, src_port=pkt.src_port,
                      dst_ip=pkt.dst_ip, dst_port=pkt.dst_port,
                      first_ts=pkt.ts or time.time())
            self._flows[ckey] = fl
        ts = pkt.ts or time.time()
        fl.last_ts = max(fl.last_ts, ts)
        fl.packets += 1
        forward = (pkt.src_ip, pkt.src_port) == (fl.src_ip, fl.src_port)
        if forward:
            fl.bytes_out += int(pkt.length or 0)
        else:
            fl.bytes_in += int(pkt.length or 0)
        fl.max_payload = max(fl.max_payload, len(pkt.payload or b""))
        if pkt.is_syn:
            fl.add_conn(ts)
        elif fl.proto == "UDP" and not fl.conns:
            fl.add_conn(ts)
        if pkt.dns_qnames:
            for q in pkt.dns_qnames:
                if q and q not in fl.dns_names and len(fl.dns_names) < 64:
                    fl.dns_names.append(q)
            if pkt.dns_qtype:
                fl.dns_qtype = pkt.dns_qtype
        if pkt.tls_hello:
            fl.tls_hellos += 1
        if pkt.tls_sni and pkt.tls_sni not in fl.snis and len(fl.snis) < 16:
            fl.snis.append(pkt.tls_sni)
        if pkt.http_host and pkt.http_host not in fl.http_hosts and len(fl.http_hosts) < 16:
            fl.http_hosts.append(pkt.http_host)
        if pkt.http_ua and pkt.http_ua not in fl.http_uas and len(fl.http_uas) < 16:
            fl.http_uas.append(pkt.http_ua)
        if pkt.http_method and pkt.http_method not in fl.http_methods and len(fl.http_methods) < 8:
            fl.http_methods.append(pkt.http_method)
        return fl

    # ------------------------------------------------------------------ #
    def snapshot(self) -> List[Flow]:
        return list(self._flows.values())

    def prune(self, now: Optional[float] = None, *, force: bool = False) -> int:
        """删掉 idle 超时的 flow（内存打满时也会强制清一批）。返回删除条数。"""
        now = time.time() if now is None else now
        if force:
            # 保留最近活跃的 3/4
            flows = sorted(self._flows.items(), key=lambda kv: kv[1].last_ts, reverse=True)
            keep = set(k for k, _ in flows[: int(len(flows) * 0.75)])
            removed = [k for k in list(self._flows) if k not in keep]
        else:
            removed = [k for k, f in self._flows.items()
                       if now - f.last_ts > self.idle_timeout]
        for k in removed:
            self._flows.pop(k, None)
        return len(removed)


# --------------------------------------------------------------------------- #
#  便捷：按目标聚合（周期信标用）
# --------------------------------------------------------------------------- #

def conn_times_by_dst(flows: Sequence[Flow]) -> Dict[Tuple[str, int, str], List[float]]:
    """把多个 flow 的连接发起时间按 (dst_ip, dst_port, proto) 合并 —— 同一 C2
    的每条 TCP 连接是不同源端口（不同 flow），周期检测必须跨 flow 看。"""
    out: Dict[Tuple[str, int, str], List[float]] = {}
    for f in flows:
        k = (f.dst_ip, f.dst_port, f.proto)
        out.setdefault(k, []).extend(f.conns)
    for k in out:
        out[k].sort()
    return out


def distinct_ports_by_src(flows: Sequence[Flow]) -> Dict[str, Set[int]]:
    out: Dict[str, Set[int]] = {}
    for f in flows:
        out.setdefault(f.src_ip, set()).add(f.dst_port)
    return out
