#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ids/selftest.py — 合成报文验证解析层 + 通用检测器（零依赖）。

每个 check 都是「造一条流量形状 → 看它是否被识别为对应行为」，
**不出现任何 C2 产品名** —— 这是本模块的设计承诺（通用、面向行为）。
"""

from __future__ import annotations

import socket
import struct
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ids.detectors import Detection, DetectorConfig, detect
from ids.engine import IdsEngine, IocMemory
from ids.flows import FlowTable
from ids.packets import ParsedPacket, parse_packet

__all__ = ["run_selftest", "build_ipv4_tcp", "build_ipv4_udp", "build_dns_query",
           "build_tls_hello", "build_http_get", "write_pcap"]


# --------------------------------------------------------------------------- #
#  造包
# --------------------------------------------------------------------------- #

def build_ipv4_tcp(src: str, dst: str, sport: int, dport: int, flags: int,
                   payload: bytes = b"", ttl: int = 64) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 0x50, flags, 65535, 0, 0) + payload
    total = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, ttl, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return ip + tcp


def build_ipv4_udp(src: str, dst: str, sport: int, dport: int, payload: bytes = b"") -> bytes:
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    total = 20 + len(udp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 17, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return ip + udp


def build_dns_query(name: str, qtype: int = 1) -> bytes:
    q = b""
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode("ascii", "replace")
    q += b"\x00"
    hdr = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    return hdr + q + struct.pack("!HH", qtype, 1)


def build_tls_hello(sni: Optional[str] = "example.com") -> bytes:
    """最小 ClientHello（带/不带 SNI）。"""
    ext = b""
    if sni:
        host = sni.encode("ascii")
        entry = struct.pack("!BH", 0, len(host)) + host
        ext += struct.pack("!HH", 0x0000, len(entry) + 2) + struct.pack("!H", len(entry)) + entry
    exts = struct.pack("!H", len(ext)) + ext
    hello = (struct.pack("!H", 0x0303) + b"\x00" * 32 + b"\x00"
             + struct.pack("!HH", 2, 0x1301) + b"\x01\x00" + exts)
    hs = b"\x01" + len(hello).to_bytes(3, "big") + hello
    return b"\x16" + struct.pack("!H", 0x0301) + struct.pack("!H", len(hs)) + hs


def build_http_get(host: str, path: str = "/", ua: Optional[str] = "Mozilla/5.0") -> bytes:
    req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
    if ua:
        req += f"User-Agent: {ua}\r\n"
    req += "\r\n"
    return req.encode("latin-1")


def write_pcap(path: str, packets: List[bytes], datalink: int = 101) -> None:
    """写一个经典 pcap（datalink 101 = LINKTYPE_RAW，即 IP 包）。"""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, datalink))
        for i, data in enumerate(packets):
            ts = 1_700_000_000 + i
            f.write(struct.pack("<IIII", ts, 0, len(data), len(data)))
            f.write(data)


# --------------------------------------------------------------------------- #
#  自检
# --------------------------------------------------------------------------- #

def run_selftest() -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    def chk(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail)})

    # ---------------- 解析层 ---------------- #
    pkt = parse_packet(build_ipv4_tcp("10.0.2.15", "10.0.2.2", 50000, 6606, 0x02), "raw", 1.0)
    chk("解析 IPv4+TCP(SYN)：五元组/flags", bool(pkt) and pkt.src_port == 50000
        and pkt.dst_port == 6606 and pkt.proto == "TCP" and pkt.is_syn,
        f"{pkt.src_ip}:{pkt.src_port}->{pkt.dst_ip}:{pkt.dst_port} syn={pkt.is_syn if pkt else None}")

    dns = build_dns_query("www.example.com", 1)
    pkt = parse_packet(build_ipv4_udp("10.0.2.15", "10.0.2.3", 55000, 53, dns), "raw", 1.0)
    chk("解析 DNS 查询名", bool(pkt) and pkt.dns_qnames == ("www.example.com",) and pkt.dns_qtype == 1,
        str(pkt.dns_qnames if pkt else None))

    hello = build_tls_hello("cdn.example.org")
    pkt = parse_packet(build_ipv4_tcp("10.0.2.15", "203.0.113.7", 50001, 443, 0x18, hello), "raw", 1.0)
    chk("解析 TLS ClientHello 的 SNI", bool(pkt) and pkt.tls_sni == "cdn.example.org",
        f"sni={getattr(pkt, 'tls_sni', None)!r}")

    hello2 = build_tls_hello(None)
    pkt = parse_packet(build_ipv4_tcp("10.0.2.15", "203.0.113.7", 50002, 443, 0x18, hello2), "raw", 1.0)
    chk("无 SNI 的 TLS ClientHello 被识别为 tls_hello", bool(pkt) and pkt.tls_hello
        and pkt.tls_sni == "", f"tls_hello={getattr(pkt, 'tls_hello', None)}")

    http = build_http_get("intranet.local", "/a", "python-requests/2.31.0")
    pkt = parse_packet(build_ipv4_tcp("10.0.2.15", "10.0.2.4", 50003, 80, 0x18, http), "raw", 1.0)
    chk("解析 HTTP 首行/Host/UA", bool(pkt) and pkt.http_method == "GET"
        and pkt.http_host == "intranet.local" and "python-requests" in pkt.http_ua,
        f"{pkt.http_method if pkt else None} {pkt.http_host if pkt else None} {pkt.http_ua if pkt else None}")

    chk("畸形数据不抛异常（返回 None）",
        parse_packet(b"\x00\x01\x02", "raw") is None and parse_packet(b"", "raw") is None)

    # ---------------- pcap 回读 ---------------- #
    tmp = Path(tempfile.mkdtemp(prefix="ids_st_"))
    pcap = tmp / "t.pcap"
    write_pcap(str(pcap), [build_ipv4_tcp("10.0.2.15", "198.51.100.9", 50500, 443, 0x18, hello2)])
    from ids.capture import PcapFileSource  # noqa: PLC0415
    got = list(PcapFileSource(str(pcap)).iter_packets())
    chk("PcapFileSource 读回 pcap", len(got) == 1 and got[0].dst_port == 443,
        f"n={len(got)}")

    # ---------------- 检测器 ---------------- #
    def new_eng(cfg: Optional[Dict[str, Any]] = None, **kw: Any) -> IdsEngine:
        return IdsEngine(cfg=cfg, **kw)

    # 1) uncommon_outbound_port（私网，3010 端口）
    eng = new_eng()
    eng.feed(ParsedPacket(ts=1.0, src_ip="10.0.2.15", dst_ip="10.0.2.2", src_port=51000,
                          dst_port=3010, proto="UDP", length=200))
    d = eng.evaluate(now=10.0)
    chk("uncommon_outbound_port：私网非常规端口（3010）命中",
        any(x.rule == "uncommon_outbound_port" for x in d), str([x.rule for x in d]))

    eng = new_eng()
    eng.feed(ParsedPacket(ts=1.0, src_ip="10.0.2.15", dst_ip="203.0.113.7", src_port=51001,
                          dst_port=443, proto="TCP", length=200))
    d = eng.evaluate(now=10.0)
    chk("uncommon_outbound_port：标准 443 不误报",
        not any(x.rule == "uncommon_outbound_port" for x in d), str([x.rule for x in d]))

    # 2) beacon_like（6 次、30s 间隔、不同源端口）
    eng = new_eng()
    for i in range(6):
        eng.feed(ParsedPacket(ts=1000.0 + i * 30, src_ip="10.0.2.15", dst_ip="203.0.113.50",
                              src_port=52000 + i, dst_port=443, proto="TCP", tcp_flags=0x02,
                              length=60))
    d = eng.evaluate(now=2000.0)
    chk("beacon_like：6 次 30s 周期连接命中",
        any(x.rule == "beacon_like" for x in d), str([x.rule for x in d]))

    # 3) port_scan（25 个目的端口）
    eng = new_eng()
    for i in range(25):
        eng.feed(ParsedPacket(ts=3000.0, src_ip="10.0.2.15", dst_ip="203.0.113.60",
                              src_port=53000 + i, dst_port=9001 + i, proto="TCP",
                              tcp_flags=0x02, length=60))
    d = eng.evaluate(now=3000.0)
    chk("port_scan：25 个目的端口命中", any(x.rule == "port_scan" for x in d),
        str(sorted({x.rule for x in d})))

    # 4) dga_like_dns
    eng = new_eng()
    dq = build_dns_query("k8x2m9q1v7zp3w4t.com")
    eng.feed(parse_packet(build_ipv4_udp("10.0.2.15", "10.0.2.3", 54000, 53, dq), "raw", 1.0))
    d = eng.evaluate(now=10.0)
    chk("dga_like_dns：随机串域名命中", any(x.rule == "dga_like_dns" for x in d),
        str([x.rule for x in d]))

    eng = new_eng()
    dq2 = build_dns_query("www.example.com")
    eng.feed(parse_packet(build_ipv4_udp("10.0.2.15", "10.0.2.3", 54001, 53, dq2), "raw", 1.0))
    d = eng.evaluate(now=10.0)
    chk("dga_like_dns：正常域名不误报", not any(x.rule == "dga_like_dns" for x in d),
        str([x.rule for x in d]))

    # 5) dns_tunnel：超长 qname
    eng = new_eng()
    long_name = ".".join(["a" * 30, "b" * 30, "com"])
    dq3 = build_dns_query(long_name)
    eng.feed(parse_packet(build_ipv4_udp("10.0.2.15", "10.0.2.3", 54002, 53, dq3), "raw", 1.0))
    d = eng.evaluate(now=10.0)
    chk("dns_tunnel_dns：超长 qname 命中", any(x.rule == "dns_tunnel_dns" for x in d),
        str([x.rule for x in d]))

    # 6) exfil_volume（调低阈值）
    eng = IdsEngine(cfg={"exfil_min_bytes": 10000, "exfil_ratio": 4.0})
    for i in range(5):
        eng.feed(ParsedPacket(ts=5.0 + i, src_ip="10.0.2.15", dst_ip="203.0.113.70",
                              src_port=55000, dst_port=443, proto="TCP", length=4000))
    d = eng.evaluate(now=10.0)
    chk("exfil_volume：出向 20KB 无回包命中", any(x.rule == "exfil_volume" for x in d),
        str([x.rule for x in d]))

    # 7) http_suspicious_client
    eng = new_eng()
    req = build_http_get("intranet.local", "/x", "python-requests/2.31.0")
    eng.feed(parse_packet(build_ipv4_tcp("10.0.2.15", "10.0.2.4", 56000, 80, 0x18, req), "raw", 1.0))
    d = eng.evaluate(now=10.0)
    chk("http_suspicious_client：脚本 UA 命中",
        any(x.rule == "http_suspicious_client" for x in d), str([x.rule for x in d]))

    # 8) tls_hello_no_sni
    eng = new_eng()
    eng.feed(parse_packet(build_ipv4_tcp("10.0.2.15", "203.0.113.7", 56001, 443, 0x18, hello2), "raw", 1.0))
    d = eng.evaluate(now=10.0)
    chk("tls_hello_no_sni：443 无 SNI 命中", any(x.rule == "tls_hello_no_sni" for x in d),
        str([x.rule for x in d]))

    # 9) icmp_large_payload
    eng = new_eng()
    eng.feed(ParsedPacket(ts=1.0, src_ip="10.0.2.15", dst_ip="203.0.113.80",
                          proto="ICMP", length=520, payload=b"\x00" * 520))
    d = eng.evaluate(now=10.0)
    chk("icmp_large_payload：500B ICMP 命中", any(x.rule == "icmp_large_payload" for x in d),
        str([x.rule for x in d]))

    # 10) lateral_multi_host
    eng = new_eng()
    for i in range(6):
        eng.feed(ParsedPacket(ts=1.0, src_ip="10.0.2.15", dst_ip=f"10.0.2.{20 + i}",
                              src_port=57000 + i, dst_port=445, proto="TCP", tcp_flags=0x02,
                              length=60))
    d = eng.evaluate(now=10.0)
    chk("lateral_multi_host：6 台主机 445 命中",
        any(x.rule == "lateral_multi_host" for x in d), str([x.rule for x in d]))

    # 11) ioc_match
    ioc = IocMemory()
    ioc.add_ip("203.0.113.99")
    ioc.add_domain("evil-c2.test")
    eng = IdsEngine(intel=ioc)
    eng.feed(ParsedPacket(ts=1.0, src_ip="10.0.2.15", dst_ip="203.0.113.99", src_port=58000,
                          dst_port=443, proto="TCP", length=60))
    d = eng.evaluate(now=10.0)
    chk("ioc_match：命中同步来的 IOC IP", any(x.rule == "ioc_match" for x in d),
        str([x.rule for x in d]))

    # 12) 去重（cooldown）
    eng = new_eng()
    eng.feed(ParsedPacket(ts=1.0, src_ip="10.0.2.15", dst_ip="10.0.2.2", src_port=51000,
                          dst_port=3010, proto="UDP", length=200))
    first = eng.evaluate(now=10.0)
    second = eng.evaluate(now=20.0)
    chk("cooldown 去重：同一发现 20s 内不重复报", len(first) >= 1 and len(second) == 0,
        f"first={len(first)} second={len(second)}")

    # 13) 端到端：analyze_pcap
    pcap2 = tmp / "t2.pcap"
    write_pcap(str(pcap2), [
        build_ipv4_tcp("10.0.2.15", "203.0.113.7", 59000, 443, 0x18, hello2),
        build_ipv4_tcp("10.0.2.15", "10.0.2.2", 59001, 6606, 0x18, b"\x00" * 200),
    ])
    eng2 = IdsEngine()
    dets = eng2.analyze_pcap(str(pcap2))
    chk("analyze_pcap 端到端：命中 TLS 无 SNI + 非常规端口",
        any(x.rule == "tls_hello_no_sni" for x in dets)
        and any(x.rule == "uncommon_outbound_port" for x in dets),
        str(sorted({x.rule for x in dets})))

    # 14) 通用性自检：规则名和判据里不得出现特定 C2 产品名（承诺）
    blob = " ".join(x.rule for x in dets) + Path(__file__).name
    bad = [w for w in ("asyncrat", "orca", "cobaltstrike", "meterpreter") if w in blob.lower()]
    chk("规则名不含特定 C2 产品名（通用性承诺）", not bad, str(bad))

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {"passed": passed, "failed": failed, "total": len(checks), "checks": checks}


if __name__ == "__main__":
    import json  # noqa: PLC0415
    r = run_selftest()
    print(json.dumps(r, ensure_ascii=False, indent=2))
    raise SystemExit(0 if r["failed"] == 0 else 1)
