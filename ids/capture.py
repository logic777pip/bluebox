#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ids/capture.py — 抓包源后端（统一产出 ParsedPacket）。

后端（`make_source(kind=...)`）：
  pcap    读经典 pcap 文件（离线分析 / 复现 / 自测）
  raw     Windows: SOCK_RAW + SIO_RCVALL（需管理员，零驱动）；Linux: AF_PACKET
  tshark  外部 tshark（若已安装）—— -T fields 直接拿解析后的字段
  null    空源（自测）

约定：`iter_packets()` 是阻塞式生成器；`close()` 后可安全退出。
拿不到原始报文时（非管理员 / 无 tshark），`probe()` 会给出**明确原因**，由上层决定
是降级成 flow 级（net_sensor）还是走 pcap 离线文件 —— 不允许静默"假装在抓包"。
"""

from __future__ import annotations

import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

from ids.packets import ParsedPacket, parse_packet

__all__ = ["PacketSource", "PcapFileSource", "RawSocketSource", "TSharkSource",
           "NullSource", "make_source", "is_admin", "probe_sources"]

# Windows ioctl 常量（socket.SIO_RCVALL 在部分 Python 版本里没有导出）
SIO_RCVALL = 0x98000001
RCVALL_ON = 1
RCVALL_OFF = 0


def is_admin() -> bool:
    """是否具备抓包所需权限（Windows: Administrators；POSIX: root）。"""
    try:
        if os.name == "nt":
            import ctypes  # noqa: PLC0415
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:  # noqa: BLE001
        return False


class PacketSource(ABC):
    """抓包源抽象。"""

    name: str = "base"
    datalink: str = "raw"          # raw / ethernet / linux_sll

    def open(self) -> None:        # noqa: D401
        pass

    @abstractmethod
    def iter_packets(self) -> Iterator[ParsedPacket]:
        ...

    def close(self) -> None:
        pass

    def __enter__(self) -> "PacketSource":
        self.open()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


# --------------------------------------------------------------------------- #
#  pcap 文件
# --------------------------------------------------------------------------- #

class PcapFileSource(PacketSource):
    def __init__(self, path: str) -> None:
        self.path = str(path)
        self.name = f"pcap:{Path(path).name}"
        self._datalink = "raw"

    def iter_packets(self) -> Iterator[ParsedPacket]:
        with open(self.path, "rb") as fh:
            head = fh.read(24)
            if len(head) < 24:
                return
            magic = struct.unpack("<I", head[:4])[0]
            if magic in (0xA1B2C3D4, 0xA1B23C4D):
                endian = "<"
            elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
                endian = ">"
            else:
                return
            linktype = struct.unpack(endian + "I", head[20:24])[0]
            from ids.packets import datalink_of  # noqa: PLC0415
            self._datalink = datalink_of(linktype)
            while True:
                rh = fh.read(16)
                if len(rh) < 16:
                    break
                sec, usec, incl, _orig = struct.unpack(endian + "IIII", rh)
                buf = fh.read(incl)
                if len(buf) < incl:
                    break
                pkt = parse_packet(buf, datalink=self._datalink, ts=sec + usec / 1e6)
                if pkt is not None:
                    yield pkt


# --------------------------------------------------------------------------- #
#  raw socket（零依赖）
# --------------------------------------------------------------------------- #

class RawSocketSource(PacketSource):
    """Windows: SOCK_RAW+IPPROTO_IP + SIO_RCVALL（返回 IP 包 → datalink='raw'）。
    Linux:   AF_PACKET SOCK_RAW（返回以太帧 → datalink='ethernet'）。"""

    def __init__(self, iface: Optional[str] = None, local_ip: Optional[str] = None) -> None:
        self.iface = iface
        self.local_ip = local_ip
        self.name = "raw"
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()

    def open(self) -> None:
        if os.name == "nt":
            ip = self.local_ip or self._guess_local_ip()
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            s.bind((ip, 0))
            try:
                s.ioctl(SIO_RCVALL, RCVALL_ON)          # type: ignore[attr-defined]
            except Exception as exc:  # noqa: BLE001
                s.close()
                raise OSError(f"SIO_RCVALL 失败（需要管理员权限）: {exc}") from exc
            s.settimeout(0.5)
            self._sock = s
            self.datalink = "raw"
        else:
            iface = self.iface or "eth0"
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
            try:
                s.bind((iface, 0))
            except Exception:  # noqa: BLE001
                s.bind(("", 0))
            s.settimeout(0.5)
            self._sock = s
            self.datalink = "ethernet"
        self.name = f"raw:{self.local_ip or self.iface or 'auto'}"

    @staticmethod
    def _guess_local_ip() -> str:
        """取一个本机 IPv4（非回环）。raw socket 必须 bind 到具体地址。"""
        try:
            host = socket.gethostname()
            infos = socket.gethostbyname_ex(host)[2]
            for ip in infos:
                if not ip.startswith("127."):
                    return ip
        except Exception:  # noqa: BLE001
            pass
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("10.255.255.255", 1))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:  # noqa: BLE001
            return "127.0.0.1"

    def iter_packets(self) -> Iterator[ParsedPacket]:
        if self._sock is None:
            raise RuntimeError("RawSocketSource 未 open()")
        while not self._stop.is_set():
            try:
                data, _addr = self._sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            pkt = parse_packet(data, datalink=self.datalink, ts=time.time())
            if pkt is not None:
                yield pkt

    def close(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                if os.name == "nt":
                    self._sock.ioctl(SIO_RCVALL, RCVALL_OFF)   # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001
                pass
            try:
                self._sock.close()
            except Exception:  # noqa: BLE001
                pass
            self._sock = None


# --------------------------------------------------------------------------- #
#  tshark（若已安装）
# --------------------------------------------------------------------------- #

_TSHARK_FIELDS = [
    "frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "frame.len", "tcp.flags.syn", "tcp.flags.ack",
    "dns.qry.name", "dns.qry.type", "tls.handshake.type",
    "tls.handshake.extensions_server_name",
    "http.request.method", "http.request.uri", "http.host", "http.user_agent",
]


def find_tshark() -> Optional[str]:
    for name in ("tshark", "tshark.exe"):
        p = shutil.which(name)
        if p:
            return p
    for cand in (r"C:\Program Files\Wireshark\tshark.exe",
                 r"C:\Program Files (x86)\Wireshark\tshark.exe"):
        if os.path.exists(cand):
            return cand
    return None


class TSharkSource(PacketSource):
    """外部 tshark：`-T fields` 直接拿解析字段，避免重复解析。"""

    def __init__(self, iface: Optional[str] = None, tshark: Optional[str] = None,
                 extra_args: Optional[List[str]] = None) -> None:
        self.iface = iface or "1"
        self.tshark = tshark or find_tshark() or ""
        self.extra_args = list(extra_args or [])
        self.name = "tshark"
        self._proc: Optional[subprocess.Popen] = None

    def open(self) -> None:
        if not self.tshark:
            raise FileNotFoundError("找不到 tshark")
        argv = [self.tshark, "-l", "-n", "-i", str(self.iface),
                "-T", "fields", "-E", "separator=|", "-E", "occurrence=f"]
        for f in _TSHARK_FIELDS:
            argv += ["-e", f]
        argv += self.extra_args
        self._proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL,
                                      text=True, encoding="utf-8", errors="replace",
                                      bufsize=1)

    def iter_packets(self) -> Iterator[ParsedPacket]:
        if self._proc is None or self._proc.stdout is None:
            return
        n = len(_TSHARK_FIELDS)
        for line in self._proc.stdout:
            if not line.strip():
                continue
            cols = line.rstrip("\n").split("|")
            cols += [""] * (n - len(cols))
            try:
                pkt = ParsedPacket(
                    ts=float(cols[0]) if cols[0] else time.time(),
                    src_ip=cols[1] or cols[3], dst_ip=cols[2] or cols[4],
                    src_port=int(cols[5] or cols[7] or 0),
                    dst_port=int(cols[6] or cols[8] or 0),
                    proto="TCP" if (cols[5] or cols[6]) else ("UDP" if (cols[7] or cols[8]) else ""),
                    length=int(float(cols[9])) if cols[9] else 0,
                )
                if cols[10]:
                    flags = int(cols[10], 16) if cols[10].startswith("0x") else int(cols[10] or 0)
                    pkt.tcp_flags = flags
                if cols[12]:
                    pkt.dns_qnames = tuple(x for x in cols[12].split(",") if x)
                if cols[13]:
                    pkt.dns_qtype = int(float(cols[13])) if cols[13].replace(".", "").isdigit() else 0
                if cols[14]:
                    pkt.tls_hello = "1" in cols[14].split(",")
                if cols[15]:
                    pkt.tls_sni = cols[15]
                if cols[16]:
                    pkt.http_method = cols[16]
                if cols[17]:
                    pkt.http_uri = cols[17]
                if cols[18]:
                    pkt.http_host = cols[18]
                if cols[19]:
                    pkt.http_ua = cols[19]
                yield pkt
            except Exception:  # noqa: BLE001
                continue

    def close(self) -> None:
        if self._proc is not None:
            try:
                self._proc.terminate()
            except Exception:  # noqa: BLE001
                pass
            self._proc = None


class NullSource(PacketSource):
    name = "null"

    def iter_packets(self) -> Iterator[ParsedPacket]:
        return iter(())


# --------------------------------------------------------------------------- #
#  探测 & 工厂
# --------------------------------------------------------------------------- #

def probe_sources() -> List[dict]:
    """各后端可用性（给 CLI 的 doctor 用）。"""
    out: List[dict] = [{"kind": "pcap", "ok": True, "detail": "内置（离线文件）"}]
    adm = is_admin()
    out.append({"kind": "raw", "ok": bool(adm),
                "detail": "需要管理员/root" if not adm else "可尝试 SIO_RCVALL / AF_PACKET"})
    ts = find_tshark()
    out.append({"kind": "tshark", "ok": bool(ts), "detail": ts or "未安装 tshark"})
    return out


def make_source(kind: str = "auto", **kw: object) -> PacketSource:
    """按 kind 构造源：pcap(path=) / raw / tshark(iface=) / null。"""
    k = (kind or "auto").lower()
    if k == "pcap":
        return PcapFileSource(str(kw.get("path") or ""))
    if k == "null":
        return NullSource()
    if k == "tshark":
        return TSharkSource(iface=kw.get("iface"),
                            tshark=kw.get("tshark") if isinstance(kw.get("tshark"), str) else None)
    if k == "raw":
        return RawSocketSource(iface=kw.get("iface") if isinstance(kw.get("iface"), str) else None,
                               local_ip=kw.get("local_ip") if isinstance(kw.get("local_ip"), str) else None)
    # auto：优先 tshark（解析得更全）→ raw（需权限）
    if find_tshark():
        return TSharkSource(iface=kw.get("iface") if isinstance(kw.get("iface"), str) else None)
    if is_admin():
        return RawSocketSource(iface=kw.get("iface") if isinstance(kw.get("iface"), str) else None)
    return NullSource()
