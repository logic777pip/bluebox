#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ids/packets.py — 纯 Python 报文解析（零依赖、不抛异常）。

支持：
  链路层  raw IP（Windows SIO_RCVALL 给的就是 IP 包）/ Ethernet(14B) / Linux SLL(16B)
  网络层  IPv4 / IPv6
  传输层  TCP / UDP / ICMP
  应用层  DNS 查询名 + qtype / TLS ClientHello 的 SNI / HTTP 首行与 Host/User-Agent

设计要点：
  * **任何解析失败都返回 None** —— 抓到的数据里什么都有，一条畸形包不能打断采集线程。
  * 不重组 TCP 流；只做「单包可看见」的东西（SNI 在 ClientHello 第一个段里，绝大多数能看到）。
  * 只为检测服务：解析结果里的字段都对应一个**通用判据**（域名/端口/SNI/UA/大小）。
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass, field
from typing import Iterator, List, Optional, Tuple

__all__ = ["ParsedPacket", "parse_packet", "parse_pcap", "pcap_packets",
           "datalink_of", "DLT_RAW", "DLT_EN10MB", "DLT_LINUX_SLL"]

DLT_RAW = 101          # LINKTYPE_RAW (pcap 里 101；libpcap 里 12/101 都有)
DLT_EN10MB = 1
DLT_LINUX_SLL = 113

IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_ICMP = 1
IPPROTO_ICMPV6 = 58

# TCP flags
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10


@dataclass
class ParsedPacket:
    """一条被解析出来的报文（只保留检测用得到的字段）。"""

    ts: float = 0.0
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    proto: str = ""                # TCP / UDP / ICMP / ICMPv6
    tcp_flags: int = 0
    length: int = 0                # IP 载荷长度（不含链路层）
    payload: bytes = b""           # 传输层载荷（限长，见 MAX_PAYLOAD）

    # 应用层窥探（都可为空）
    dns_qnames: Tuple[str, ...] = ()
    dns_qtype: int = 0
    tls_sni: str = ""
    tls_hello: bool = False        # 这是一个 TLS ClientHello
    http_method: str = ""
    http_uri: str = ""
    http_host: str = ""
    http_ua: str = ""

    @property
    def is_syn(self) -> bool:
        return self.proto == "TCP" and bool(self.tcp_flags & TCP_SYN) \
            and not (self.tcp_flags & TCP_ACK)

    def to_dict(self) -> dict:
        return {
            "ts": self.ts, "src_ip": self.src_ip, "dst_ip": self.dst_ip,
            "src_port": self.src_port, "dst_port": self.dst_port,
            "proto": self.proto, "length": self.length,
            "dns": list(self.dns_qnames), "sni": self.tls_sni,
            "http_method": self.http_method, "http_host": self.http_host,
            "http_uri": self.http_uri, "http_ua": self.http_ua,
        }


# 只保留前 N 字节载荷（解析 DNS/TLS/HTTP 头部足够；也防止把大包整份留内存）
MAX_PAYLOAD = 2048


def _be16(b: bytes, off: int) -> int:
    return (b[off] << 8) | b[off + 1]


def _ip4(bs: bytes) -> str:
    return ".".join(str(x) for x in bs)


def _ip6(bs: bytes) -> str:
    # 压缩表示交给标准库，避免手写压零出错
    import ipaddress  # noqa: PLC0415
    return str(ipaddress.IPv6Address(bytes(bs)))


# --------------------------------------------------------------------------- #
#  应用层解析
# --------------------------------------------------------------------------- #

def _dns_read_name(buf: bytes, off: int, depth: int = 0) -> Tuple[str, int]:
    """读一个 DNS 名字，返回 (name, 新的 offset)。遇到压缩指针就终止跳转。"""
    labels: List[str] = []
    jumped = False
    end_off = off
    for _ in range(64):                     # label 数量上限
        if off >= len(buf):
            break
        ln = buf[off]
        if ln == 0:
            off += 1
            if not jumped:
                end_off = off
            break
        if (ln & 0xC0) == 0xC0:             # 压缩指针
            if off + 1 >= len(buf):
                break
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                end_off = off + 2
            if depth > 4:
                break
            off = ptr
            jumped = True
            depth += 1
            continue
        if ln > 63:
            break
        lab = buf[off + 1: off + 1 + ln]
        try:
            labels.append(lab.decode("ascii", "replace"))
        except Exception:  # noqa: BLE001
            labels.append("")
        off += 1 + ln
        if not jumped:
            end_off = off
    return ".".join(x for x in labels if x), end_off


def parse_dns(payload: bytes) -> Tuple[Tuple[str, ...], int]:
    """解析 DNS 报文的问题段。返回 (qnames, qtype)。失败返回 ((), 0)。"""
    if len(payload) < 12:
        return (), 0
    qdcount = _be16(payload, 4)
    if qdcount <= 0 or qdcount > 8:
        return (), 0
    off = 12
    names: List[str] = []
    qtype = 0
    for i in range(qdcount):
        name, off2 = _dns_read_name(payload, off)
        if off2 <= off or off2 + 4 > len(payload):
            break
        qt = _be16(payload, off2)
        if i == 0:
            qtype = qt
        if name:
            names.append(name)
        off = off2 + 4
    return tuple(names), qtype


def parse_tls_sni(payload: bytes) -> Tuple[bool, str]:
    """尽力从 TLS ClientHello 里取 SNI。返回 (是否 ClientHello, sni)。"""
    if len(payload) < 6 or payload[0] != 0x16:          # handshake
        return False, ""
    rec_len = _be16(payload, 4)
    body = payload[5: 5 + max(0, rec_len)]
    if len(body) < 4 or body[0] != 0x01:                 # ClientHello
        return False, ""
    hs_len = (body[1] << 16) | (body[2] << 8) | body[3]
    b = body[4: 4 + max(0, hs_len)]
    try:
        off = 0
        off += 2                                          # version
        off += 32                                         # random
        if off >= len(b):
            return True, ""
        sid_len = b[off]
        off += 1 + sid_len
        if off + 2 > len(b):
            return True, ""
        cs_len = _be16(b, off)
        off += 2 + cs_len
        if off >= len(b):
            return True, ""
        comp_len = b[off]
        off += 1 + comp_len
        if off + 2 > len(b):
            return True, ""
        ext_total = _be16(b, off)
        off += 2
        ext_end = min(len(b), off + ext_total)
        while off + 4 <= ext_end:
            etype = _be16(b, off)
            elen = _be16(b, off + 2)
            off += 4
            if etype == 0x0000:                           # server_name
                e = b[off: off + elen]
                if len(e) >= 5:
                    # list_len(2) + name_type(1) + name_len(2) + name
                    ln = _be16(e, 3)
                    sni = e[5: 5 + ln].decode("ascii", "replace")
                    return True, sni
            off += elen
    except Exception:  # noqa: BLE001
        return True, ""
    return True, ""


_HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ")


def parse_http(payload: bytes) -> Tuple[str, str, str, str]:
    """解析 HTTP 请求首行与 Host/User-Agent。返回 (method, uri, host, ua)。"""
    if not payload.startswith(_HTTP_METHODS):
        return "", "", "", ""
    head = payload[:MAX_PAYLOAD]
    idx = head.find(b"\r\n\r\n")
    if idx > 0:
        head = head[:idx]
    lines = head.split(b"\r\n")
    try:
        parts = lines[0].decode("latin-1").split(" ")
        method = parts[0] if parts else ""
        uri = parts[1] if len(parts) > 1 else ""
    except Exception:  # noqa: BLE001
        method, uri = "", ""
    host = ua = ""
    for ln in lines[1:]:
        b = ln.split(b":", 1)
        if len(b) != 2:
            continue
        k = b[0].strip().lower()
        v = b[1].strip().decode("latin-1", "replace")
        if k == b"host":
            host = v
        elif k == b"user-agent":
            ua = v
    return method, uri, host, ua


# --------------------------------------------------------------------------- #
#  传输层 / 网络层
# --------------------------------------------------------------------------- #

def _parse_tcp(p: bytes, pkt: ParsedPacket) -> Optional[int]:
    """返回 TCP 头长度（payload 起点），失败 None。"""
    if len(p) < 20:
        return None
    pkt.src_port = _be16(p, 0)
    pkt.dst_port = _be16(p, 2)
    pkt.tcp_flags = p[13]
    data_off = (p[12] >> 4) * 4
    if data_off < 20 or data_off > len(p):
        return None
    pkt.proto = "TCP"
    return data_off


def _parse_udp(p: bytes, pkt: ParsedPacket) -> Optional[int]:
    if len(p) < 8:
        return None
    pkt.src_port = _be16(p, 0)
    pkt.dst_port = _be16(p, 2)
    pkt.proto = "UDP"
    return 8


def _parse_l4(data: bytes, proto: int, pkt: ParsedPacket) -> bool:
    """填充 4 层字段 + 应用层窥探。失败 False。"""
    off = _parse_tcp(data, pkt) if proto == IPPROTO_TCP else None
    if off is None and proto == IPPROTO_UDP:
        off = _parse_udp(data, pkt)
    if off is None:
        if proto in (IPPROTO_ICMP, IPPROTO_ICMPV6):
            pkt.proto = "ICMP" if proto == IPPROTO_ICMP else "ICMPv6"
            pkt.payload = data[:MAX_PAYLOAD]
            return True
        return False

    payload = data[off: off + MAX_PAYLOAD]
    pkt.payload = payload
    if not payload:
        return True

    if pkt.proto == "UDP" and (pkt.dst_port == 53 or pkt.src_port == 53):
        names, qt = parse_dns(payload)
        if names:
            pkt.dns_qnames = names
            pkt.dns_qtype = qt
        return True

    if pkt.proto == "TCP" and pkt.dst_port in (443, 8443) and payload[:1] == b"\x16":
        is_hello, sni = parse_tls_sni(payload)
        pkt.tls_hello = is_hello
        pkt.tls_sni = sni
        return True

    if pkt.proto == "TCP" and payload[:1] in b"GPHDOPU":
        m, u, h, ua = parse_http(payload)
        if m:
            pkt.http_method, pkt.http_uri, pkt.http_host, pkt.http_ua = m, u, h, ua
    return True


# --------------------------------------------------------------------------- #
#  入口：parse_packet
# --------------------------------------------------------------------------- #

def parse_packet(data: bytes, datalink: str = "raw", ts: float = 0.0) -> Optional[ParsedPacket]:
    """解析一条原始帧。

    datalink: "raw"（IP 包，Windows SIO_RCVALL）/ "ethernet" / "linux_sll"
    """
    try:
        if not data:
            return None
        pkt = ParsedPacket(ts=ts or time.time())
        off = 0

        if datalink == "ethernet":
            if len(data) < 14:
                return None
            ethertype = _be16(data, 12)
            off = 14
            while ethertype in (0x8100, 0x88A8) and len(data) >= off + 4:   # VLAN
                ethertype = _be16(data, off + 2)
                off += 4
            if ethertype == 0x0800:
                pass                     # IPv4
            elif ethertype == 0x86DD:
                pass                     # IPv6
            else:
                return None              # ARP 等，跳过
        elif datalink == "linux_sll":
            if len(data) < 16:
                return None
            off = 16

        b = data[off:]
        if len(b) < 20:
            return None
        ver = b[0] >> 4
        if ver == 4:
            ihl = (b[0] & 0x0F) * 4
            if ihl < 20 or ihl > len(b):
                return None
            total_len = _be16(b, 2)
            pkt.length = total_len if total_len else len(b)
            proto = b[9]
            pkt.src_ip = _ip4(b[12:16])
            pkt.dst_ip = _ip4(b[16:20])
            l4 = b[ihl: total_len if 20 <= total_len <= len(b) else len(b)]
        elif ver == 6:
            if len(b) < 40:
                return None
            plen = _be16(b, 4)
            proto = b[6]
            pkt.src_ip = _ip6(b[8:24])
            pkt.dst_ip = _ip6(b[24:40])
            pkt.length = plen + 40
            l4 = b[40: 40 + plen] if plen else b[40:]
        else:
            return None

        if not _parse_l4(l4, proto, pkt):
            return None
        return pkt
    except Exception:  # noqa: BLE001
        return None


# --------------------------------------------------------------------------- #
#  pcap 文件读取（离线分析 / 自测 / 复现）
# --------------------------------------------------------------------------- #

def datalink_of(value: int) -> str:
    if value == DLT_EN10MB:
        return "ethernet"
    if value == DLT_LINUX_SLL:
        return "linux_sll"
    return "raw"


def pcap_packets(path: str):
    """迭代一个 classic pcap 文件 → (ts, bytes)。不支持 pcapng（返回空）。"""
    with open(path, "rb") as fh:
        head = fh.read(24)
        if len(head) < 24:
            return
        magic = struct.unpack("<I", head[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):          # 小端
            endian = "<"
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1):        # 大端
            endian = ">"
        else:
            return                                       # pcapng/未知
        linktype = struct.unpack(endian + "I", head[20:24])[0]
        datalink = datalink_of(linktype)
        while True:
            rh = fh.read(16)
            if len(rh) < 16:
                break
            sec, usec, incl, orig = struct.unpack(endian + "IIII", rh)
            buf = fh.read(incl)
            if len(buf) < incl:
                break
            ts = sec + usec / 1e6
            yield ts, buf, datalink


def parse_pcap(path: str) -> Iterator[ParsedPacket]:
    """迭代 pcap 文件 → ParsedPacket（解析失败的包直接跳过）。"""
    for ts, buf, datalink in pcap_packets(path):
        pkt = parse_packet(buf, datalink=datalink, ts=ts)
        if pkt is not None:
            yield pkt
