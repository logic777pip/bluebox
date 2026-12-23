#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ids/detectors.py — **通用**入侵检测器（行为/统计/结构，不针对任何具体 C2 家族）。

为什么要强调「通用」：
  实样本测试（docs/C2_RESPONSE_TEST.md）暴露的教训是——「针对某个 C2 的字符串/端口」
  只能测出「针对它的规则有没有写对」，对别的样本毫无意义。这里每条判据都必须能说出
  「它在描述什么一类行为」，而不是「它在匹配谁家的产品」。

检测器清单（全部基于 flow 特征，不查产品名）：
  uncommon_outbound_port  出向连到非标准端口（含私网目标）——最常见的 C2 载体
  beacon_like             到同一目标的连接间隔高度规律（周期信标）
  port_scan               一个源在窗口内触达大量目的端口
  dga_like_dns            DNS 查询名呈现随机串（熵高/元音比例低）
  dns_tunnel_dns          超长 qname / TXT、NULL 查询 / 同基域大量子域
  exfil_volume            出向字节显著大于入向且体量可观（外传）
  http_suspicious_client  HTTP 请求 UA 是脚本/扫描器类，或缺少 UA
  tls_hello_no_sni        443 上的 TLS ClientHello 没有 SNI（裸 IP 直连 / 非浏览器客户端）
  icmp_large_payload      ICMP 载荷异常大（ICMP 隧道）
  lateral_multi_host      同一源访问多台主机的管理端口（内网横向）
  ioc_match              命中本地/同步来的 IOC（IP / 域名）

输出：Detection(rule, severity, score, detail, evidence, ts)
分值口径与 net_sensor 对齐：>=30 视为「值得进研判」，>=60 视为「高置信」。
"""

from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ids.flows import Flow, conn_times_by_dst, distinct_ports_by_src

__all__ = ["Detection", "DetectorConfig", "detect", "RULES"]

# ---- 常见「正常」出站端口（非此集合且 >1024 的端口 → uncommon_outbound_port）----
DEFAULT_BENIGN_PORTS: Set[int] = {
    20, 21, 22, 25, 53, 67, 68, 80, 88, 110, 123, 135, 137, 138, 139, 143, 161, 389,
    443, 445, 465, 587, 636, 853, 993, 995, 1433, 1521, 3128, 3306, 3389, 5060, 5432,
    5985, 5986, 6379, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9418,
}

# 弱可疑端口：单独命中只给低分（正常工具也会用）
DEFAULT_SOFT_PORTS: Set[int] = {3333, 4444, 5555, 6666, 7777, 8888, 9999, 4443, 2052,
                                2053, 2082, 2086, 31337, 33899, 6667}

# 管理端口（横向移动）
DEFAULT_LATERAL_PORTS: Set[int] = {135, 139, 445, 3389, 5985, 5986}

# 明说「这是脚本/扫描器」的 UA 片段（通用，不可枚举全部；配 make_ua 白名单）
DEFAULT_SUSPICIOUS_UA: Tuple[str, ...] = (
    "curl/", "wget/", "python-requests", "python-urllib", "python/", "go-http-client",
    "powershell", "windows-http", "nmap", "sqlmap", "masscan", "zgrab", "nikto",
    "libwww-perl", "java/", "mozilla/4.0 (compatible; msie 6", "httpie",
)

DEFAULT_ALLOW_DOMAINS: Tuple[str, ...] = (
    "microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com", "msftconnecttest.com",
    "office365.com", "live.com", "msn.com", "bing.com", "google.com", "gstatic.com",
    "youtube.com", "apple.com", "icloud.com", "cloudflare.com", "akamai.net",
    "akamaiedge.net", "amazonaws.com", "azure.com", "azureedge.net", "github.com",
    "ubuntu.com", "debian.org", "mozilla.org", "mozilla.net", "adobe.com",
    "firefox.com", "harica.gr", "digicert.com", "verisign.com", "sectigo.com",
    "baidu.com", "qq.com", "aliyun.com", "taobao.com", "tencent.com", "weixin.qq.com",
)

_UA_SAFE_PREFIX = ("mozilla/", "opera/", "chrome/")


@dataclass
class Detection:
    rule: str
    severity: str           # LOW / MEDIUM / HIGH / CRITICAL
    score: int
    detail: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    ts: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {"rule": self.rule, "severity": self.severity, "score": self.score,
                "detail": self.detail, "evidence": self.evidence,
                "ts": self.ts or time.time()}


@dataclass
class DetectorConfig:
    benign_ports: Set[int] = None                # type: ignore[assignment]
    soft_ports: Set[int] = None                  # type: ignore[assignment]
    lateral_ports: Set[int] = None               # type: ignore[assignment]
    suspicious_ua: Tuple[str, ...] = DEFAULT_SUSPICIOUS_UA
    allow_domains: Tuple[str, ...] = DEFAULT_ALLOW_DOMAINS

    beacon_min_conns: int = 4
    beacon_min_gap: float = 15.0
    beacon_max_cv: float = 0.25

    port_scan_min_ports: int = 20
    dga_min_len: int = 12
    dga_min_entropy: float = 3.5
    dns_long_qname: int = 60
    dns_many_subdomains: int = 24
    exfil_min_bytes: int = 8 * 1024 * 1024
    exfil_ratio: float = 4.0
    icmp_large_payload: int = 400
    lateral_min_hosts: int = 5
    uncommon_min_bytes: int = 128

    def __post_init__(self) -> None:
        self.benign_ports = set(self.benign_ports or DEFAULT_BENIGN_PORTS)
        self.soft_ports = set(self.soft_ports or DEFAULT_SOFT_PORTS)
        self.lateral_ports = set(self.lateral_ports or DEFAULT_LATERAL_PORTS)

    _SET_FIELDS = ("benign_ports", "soft_ports", "lateral_ports")
    _TUPLE_FIELDS = ("suspicious_ua", "allow_domains")

    @classmethod
    def from_dict(cls, raw: Optional[Dict[str, Any]]) -> "DetectorConfig":
        raw = dict(raw or {})
        kw: Dict[str, Any] = {}
        for k, v in raw.items():
            if not hasattr(cls, k):
                continue
            if k in cls._SET_FIELDS:
                kw[k] = set(v)
            elif k in cls._TUPLE_FIELDS:
                kw[k] = tuple(v)
            else:
                cur = getattr(cls, k)
                kw[k] = bool(v) if isinstance(cur, bool) else type(cur)(v)
        return cls(**kw)  # type: ignore[arg-type]


RULES = (
    "uncommon_outbound_port", "beacon_like", "port_scan", "dga_like_dns",
    "dns_tunnel_dns", "exfil_volume", "http_suspicious_client", "tls_hello_no_sni",
    "icmp_large_payload", "lateral_multi_host", "ioc_match",
)


# --------------------------------------------------------------------------- #
#  小工具
# --------------------------------------------------------------------------- #

def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _vowel_ratio(s: str) -> float:
    if not s:
        return 0.0
    v = sum(1 for ch in s.lower() if ch in "aeiou")
    return v / float(len(s))


def _registrable_domain(name: str) -> str:
    """粗略的「可注册域」：最后两段（够用于同基域统计与白名单判断）。"""
    parts = [p for p in (name or "").lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    return ".".join(parts[-2:])


def _domain_allowed(name: str, allow: Sequence[str]) -> bool:
    low = (name or "").lower().strip(".")
    return any(low == a or low.endswith("." + a) for a in allow)


def _looks_random_label(label: str, min_len: int, min_entropy: float) -> bool:
    lab = label.strip().lower()
    if len(lab) < min_len:
        return False
    if not re.fullmatch(r"[a-z0-9\-_.]+", lab):
        return False
    _l = lab.replace("-", "").replace(".", "")
    if not _l:
        return False
    if _entropy(_l) < min_entropy:
        return False
    # 随机串里元音比例通常很低（<0.25）；中文域名/正常词会被这个条件滤掉
    if _vowel_ratio(_l) > 0.30:
        return False
    # 纯数字/十六进制串（mac 地址、uuid）也算随机（但要求有字母）
    if not any(c.isalpha() for c in _l):
        return False
    return True


# --------------------------------------------------------------------------- #
#  各检测器
# --------------------------------------------------------------------------- #

def _det_uncommon_port(f: Flow, cfg: DetectorConfig) -> Optional[Detection]:
    if f.bytes_out < cfg.uncommon_min_bytes:
        return None
    port = f.dst_port
    if (port in cfg.benign_ports) or port < 1024:
        return None
    soft = port in cfg.soft_ports
    score = 15 if soft else 25
    # 私网目标也是 C2 的常见形态（内网跳板），不能豁免；但分值略低
    private = f.dst_ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                                   "172.19.", "172.2", "172.30.", "172.31.", "127."))
    if private and not soft:
        score = 20
    sev = "MEDIUM" if score >= 20 else "LOW"
    return Detection(
        "uncommon_outbound_port", sev, score,
        f"出向连接到非标准端口 {port}（{f.dst_ip}，{f.proto}，出 {f.bytes_out} B / 入 {f.bytes_in} B，"
        f"{f.packets} 包）{ '；目标为私网地址（内网 C2/跳板同样常见）' if private else ''}",
        {"dst_ip": f.dst_ip, "dst_port": port, "proto": f.proto,
         "bytes_out": f.bytes_out, "bytes_in": f.bytes_in, "packets": f.packets},
        ts=f.last_ts,)


def _det_beacon(flows: Sequence[Flow], cfg: DetectorConfig) -> List[Detection]:
    out: List[Detection] = []
    for (dst_ip, dst_port, proto), ts in conn_times_by_dst(flows).items():
        if len(ts) < cfg.beacon_min_conns:
            continue
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        if not gaps:
            continue
        mean = sum(gaps) / len(gaps)
        if mean < cfg.beacon_min_gap:
            continue
        var = sum((g - mean) ** 2 for g in gaps) / len(gaps)
        cv = (var ** 0.5) / mean if mean else 9.9
        if cv < cfg.beacon_max_cv:
            out.append(Detection(
                "beacon_like", "HIGH", 55,
                f"到 {dst_ip}:{dst_port}（{proto}）的连接间隔高度规律："
                f"{len(ts)} 次连接，均值 {mean:.1f}s，变异系数 {cv:.2f}（周期信标）",
                {"dst_ip": dst_ip, "dst_port": dst_port, "proto": proto,
                 "conns": len(ts), "mean_gap": round(mean, 1), "cv": round(cv, 3)},
                ts=ts[-1]))
    return out


def _det_port_scan(flows: Sequence[Flow], cfg: DetectorConfig) -> List[Detection]:
    out: List[Detection] = []
    for src, ports in distinct_ports_by_src(flows).items():
        if len(ports) >= cfg.port_scan_min_ports:
            out.append(Detection(
                "port_scan", "HIGH", 50,
                f"{src} 在窗口内触达 {len(ports)} 个不同目的端口（端口扫描/横向探测）",
                {"src_ip": src, "distinct_ports": len(ports),
                 "sample": sorted(ports)[:20]}, ts=time.time()))
    return out


def _det_dga(flows: Sequence[Flow], cfg: DetectorConfig) -> List[Detection]:
    out: List[Detection] = []
    seen: Set[str] = set()
    for f in flows:
        for q in f.dns_names:
            if q in seen:
                continue
            seen.add(q)
            if _domain_allowed(q, cfg.allow_domains):
                continue
            labels = q.lower().split(".")
            if len(labels) < 2:
                continue
            # 只检查主域名左侧的第一个 label（子域名里常见随机 ID，CDN 也如此）
            label = labels[-2] if len(labels) >= 2 else labels[0]
            if _looks_random_label(label, cfg.dga_min_len, cfg.dga_min_entropy):
                out.append(Detection(
                    "dga_like_dns", "MEDIUM", 30,
                    f"DNS 查询名疑似 DGA：{q}（标签 '{label}' 熵={_entropy(label):.2f}，"
                    f"元音比={_vowel_ratio(label):.2f}）",
                    {"qname": q, "label": label,
                     "entropy": round(_entropy(label), 2),
                     "vowel_ratio": round(_vowel_ratio(label), 2)},
                    ts=f.last_ts))
    return out


def _det_dns_tunnel(flows: Sequence[Flow], cfg: DetectorConfig) -> List[Detection]:
    out: List[Detection] = []
    by_base: Dict[str, List[str]] = {}
    for f in flows:
        for q in f.dns_names:
            base = _registrable_domain(q)
            by_base.setdefault(base, []).append(q)
            if len(q) >= cfg.dns_long_qname:
                out.append(Detection(
                    "dns_tunnel_dns", "MEDIUM", 35,
                    f"超长 DNS 查询名（{len(q)} 字符，疑数据外带/DNS 隧道）：{q[:80]}…",
                    {"qname": q, "length": len(q)}, ts=f.last_ts))
            if f.dns_qtype in (16, 10):          # TXT / NULL
                out.append(Detection(
                    "dns_tunnel_dns", "MEDIUM", 30,
                    f"DNS 查询类型 {f.dns_qtype}（TXT/NULL，隧道常见载体）：{q[:80]}",
                    {"qname": q, "qtype": f.dns_qtype}, ts=f.last_ts))
    for base, names in by_base.items():
        if len(names) >= cfg.dns_many_subdomains and not _domain_allowed(base, cfg.allow_domains):
            out.append(Detection(
                "dns_tunnel_dns", "MEDIUM", 30,
                f"同一基域 {base} 出现 {len(names)} 个不同查询名（疑随机子域/隧道）",
                {"base_domain": base, "n_names": len(names),
                 "sample": sorted(names)[:10]}, ts=time.time()))
    return out


def _det_exfil(flows: Sequence[Flow], cfg: DetectorConfig) -> List[Detection]:
    out: List[Detection] = []
    for f in flows:
        if f.bytes_out >= cfg.exfil_min_bytes and f.bytes_out > cfg.exfil_ratio * (f.bytes_in + 1):
            out.append(Detection(
                "exfil_volume", "MEDIUM", 40,
                f"出向数据量异常：到 {f.dst_ip}:{f.dst_port} 出 {f.bytes_out / 1e6:.1f} MB / "
                f"入 {f.bytes_in / 1e6:.1f} MB（出/入 = {f.bytes_out / (f.bytes_in + 1):.1f}）",
                {"dst_ip": f.dst_ip, "dst_port": f.dst_port,
                 "bytes_out": f.bytes_out, "bytes_in": f.bytes_in}, ts=f.last_ts))
    return out


def _det_http_client(flows: Sequence[Flow], cfg: DetectorConfig) -> List[Detection]:
    out: List[Detection] = []
    for f in flows:
        if not f.http_methods:
            continue
        uas = [u for u in f.http_uas if u]
        if not uas:
            out.append(Detection(
                "http_suspicious_client", "LOW", 15,
                f"HTTP 请求缺少 User-Agent：{f.http_hosts[0] if f.http_hosts else f.dst_ip}"
                f"（{', '.join(f.http_methods[:3])}）",
                {"host": f.http_hosts[:3], "methods": f.http_methods[:3]}, ts=f.last_ts))
            continue
        for ua in uas:
            low = ua.lower()
            if low.startswith(_UA_SAFE_PREFIX):
                continue
            hit = next((p for p in cfg.suspicious_ua if p in low), None)
            if hit:
                out.append(Detection(
                    "http_suspicious_client", "MEDIUM", 30,
                    f"HTTP 客户端 UA 属脚本/扫描器类：'{ua[:80]}'（命中 '{hit}'）→ "
                    f"{f.http_hosts[0] if f.http_hosts else f.dst_ip}",
                    {"ua": ua[:200], "host": f.http_hosts[:3], "matched": hit,
                     "uri": f.http_uri if hasattr(f, "http_uri") else ""},
                    ts=f.last_ts))
                break
    return out


def _det_tls_no_sni(flows: Sequence[Flow], cfg: DetectorConfig) -> List[Detection]:
    """443 上的 TLS ClientHello 没带 SNI —— 裸 IP 直连、或非浏览器客户端。
    合法流量也会命中（老客户端），因此只给 LOW。"""
    out: List[Detection] = []
    for f in flows:
        if f.proto == "TCP" and f.tls_hellos > 0 and not f.snis:
            out.append(Detection(
                "tls_hello_no_sni", "LOW", 15,
                f"TLS ClientHello 未携带 SNI：{f.dst_ip}:{f.dst_port}（裸 IP 直连／非浏览器客户端）",
                {"dst_ip": f.dst_ip, "dst_port": f.dst_port},
                ts=f.last_ts))
    return out


def _det_icmp(flows: Sequence[Flow], cfg: DetectorConfig) -> List[Detection]:
    out: List[Detection] = []
    for f in flows:
        if f.proto not in ("ICMP", "ICMPv6"):
            continue
        if f.max_payload >= cfg.icmp_large_payload:
            out.append(Detection(
                "icmp_large_payload", "MEDIUM", 30,
                f"ICMP 载荷异常大（{f.max_payload} 字节，疑 ICMP 隧道）：{f.src_ip} → {f.dst_ip}",
                {"src_ip": f.src_ip, "dst_ip": f.dst_ip, "max_payload": f.max_payload},
                ts=f.last_ts))
    return out


def _det_lateral(flows: Sequence[Flow], cfg: DetectorConfig) -> List[Detection]:
    out: List[Detection] = []
    by_src: Dict[str, Set[str]] = {}
    for f in flows:
        if f.dst_port in cfg.lateral_ports:
            by_src.setdefault(f.src_ip, set()).add(f.dst_ip)
    for src, dsts in by_src.items():
        if len(dsts) >= cfg.lateral_min_hosts:
            out.append(Detection(
                "lateral_multi_host", "HIGH", 45,
                f"{src} 访问 {len(dsts)} 台主机的管理端口（135/139/445/3389/5985…，内网横向）",
                {"src_ip": src, "n_hosts": len(dsts), "hosts": sorted(dsts)[:10]},
                ts=time.time()))
    return out


def _det_ioc(flows: Sequence[Flow], intel: Any) -> List[Detection]:
    """命中本地/同步来的 IOC（由 p2p/情报层提供）。intel 需要有
    `is_malicious_ip(ip)` / `is_malicious_domain(dom)` 两个方法。"""
    if intel is None:
        return []
    out: List[Detection] = []
    for f in flows:
        try:
            if hasattr(intel, "is_malicious_ip") and intel.is_malicious_ip(f.dst_ip):
                out.append(Detection(
                    "ioc_match", "HIGH", 80,
                    f"目标 {f.dst_ip} 命中已知恶意外联 IOC（ip）→ {f.dst_ip}:{f.dst_port}",
                    {"dst_ip": f.dst_ip, "dst_port": f.dst_port, "ioc_type": "ip"},
                    ts=f.last_ts))
        except Exception:  # noqa: BLE001
            pass
        for name in list(f.dns_names) + list(f.snis) + list(f.http_hosts):
            try:
                if hasattr(intel, "is_malicious_domain") and intel.is_malicious_domain(name):
                    out.append(Detection(
                        "ioc_match", "HIGH", 80,
                        f"域名 {name} 命中已知恶意外联 IOC（domain）",
                        {"domain": name, "dst_ip": f.dst_ip, "ioc_type": "domain"},
                        ts=f.last_ts))
                    break
            except Exception:  # noqa: BLE001
                pass
    return out


# --------------------------------------------------------------------------- #
#  总入口
# --------------------------------------------------------------------------- #

def detect(flows: Sequence[Flow], *, cfg: Optional[DetectorConfig] = None,
           intel: Any = None, now: Optional[float] = None) -> List[Detection]:
    """对 flow 快照跑全部检测器，返回去重后的 Detection 列表（按分值降序）。"""
    cfg = cfg or DetectorConfig()
    out: List[Detection] = []
    for f in flows:
        d = _det_uncommon_port(f, cfg)
        if d:
            out.append(d)
    out.extend(_det_beacon(flows, cfg))
    out.extend(_det_port_scan(flows, cfg))
    out.extend(_det_dga(flows, cfg))
    out.extend(_det_dns_tunnel(flows, cfg))
    out.extend(_det_exfil(flows, cfg))
    out.extend(_det_http_client(flows, cfg))
    out.extend(_det_tls_no_sni(flows, cfg))
    out.extend(_det_icmp(flows, cfg))
    out.extend(_det_lateral(flows, cfg))
    out.extend(_det_ioc(flows, intel))

    # 去重：同 (rule, dst_ip, dst_port, 证据关键字段) 只留一条
    seen: Set[Tuple] = set()
    uniq: List[Detection] = []
    for d in out:
        key = (d.rule, d.evidence.get("dst_ip", ""), d.evidence.get("dst_port", ""),
               d.evidence.get("qname", ""), d.evidence.get("domain", ""),
               d.evidence.get("src_ip", ""))
        if key in seen:
            continue
        seen.add(key)
        uniq.append(d)
    uniq.sort(key=lambda x: (-x.score, x.rule))
    return uniq
