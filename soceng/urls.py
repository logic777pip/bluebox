#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""soceng/urls.py — 钓鱼 URL / 域名判定（通用启发式 + 可选 IOC）。

判据（描述「这是哪一类钓鱼链接」，不是黑名单）：
  url_userinfo           `http://brand.com@evil.tld/…` 式的用户名欺骗
  url_ip_host            主机是 IP 字面量（钓鱼/落地页常用）
  url_punycode           国际化域名 / punycode（xn--）—— 同形字仿冒
  url_nonstandard_port   非 80/443 端口
  url_many_subdomains    子域过多（login.secure.verify.xxx.evil.tld）
  url_suspicious_tld     高滥用 TLD（top/xyz/click/zip/cf/tk/gq/…）
  url_brand_impersonation 品牌词出现在子域/路径里，但注册域不是该品牌
  url_typosquat          注册域与品牌名的编辑距离 ≤1（g00gle / rnicrosoft）
  url_ioc_hit            命中本地 / p2p 同步来的 IOC
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlsplit

__all__ = ["analyze_url", "BRAND_DOMAINS", "SUSPICIOUS_TLDS", "registrable_domain"]

#: 品牌 → 其合法的注册域（允许其子域）。可按需扩充。
BRAND_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "microsoft": ("microsoft.com", "live.com", "office.com", "office365.com",
                  "outlook.com", "microsoftonline.com", "azure.com", "msn.com"),
    "apple": ("apple.com", "icloud.com"),
    "google": ("google.com", "gmail.com", "googleusercontent.com"),
    "github": ("github.com",),
    "alipay": ("alipay.com", "alibaba.com", "taobao.com"),
    "taobao": ("taobao.com", "tmall.com", "alibaba.com"),
    "tencent": ("qq.com", "wechat.com", "weixin.qq.com", "tencent.com"),
    "wechat": ("wechat.com", "weixin.qq.com", "qq.com"),
    "icbc": ("icbc.com.cn",),
    "cmbchina": ("cmbchina.com",),
    "gov": ("gov.cn",),
    "aliyun": ("aliyun.com", "aliyuncs.com"),
    "amazon": ("amazon.com", "amazonaws.com"),
    "paypal": ("paypal.com",),
}

SUSPICIOUS_TLDS: Set[str] = {
    "top", "xyz", "click", "link", "zip", "mov", "cc", "cf", "tk", "ml", "ga", "gq",
    "work", "loan", "icu", "vip", "buzz", "monster", "rest", "quest", "cam", "sbs",
    "country", "kim", "men", "date", "review", "trade", "stream", "download", "racing",
    "win", "bid", "party", "cricket", "science", "pw", "su", "ws",
}

_MAX_SUBDOMAINS = 4
_OK_PORTS = ("", "80", "443", "8080", "8443")


def registrable_domain(host: str) -> str:
    """粗略可注册域（最后两段；足够做白名单/品牌判断）。"""
    h = (host or "").strip().lower().strip(".")
    parts = [p for p in h.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    return ".".join(parts[-2:])


def _levenshtein_le1(a: str, b: str) -> bool:
    """编辑距离是否 <= 1（只关心「差一个字母」的 typo）。"""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        return sum(1 for x, y in zip(a, b) if x != y) <= 1
    # 长度差 1：短的是长的一个插入
    s, l = (a, b) if la < lb else (b, a)
    i = j = 0
    skipped = False
    while i < len(s) and j < len(l):
        if s[i] == l[j]:
            i += 1
            j += 1
        elif skipped:
            return False
        else:
            skipped = True
            j += 1
    return True


def analyze_url(url: str, *, ioc_domains: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    raw = (url or "").strip()
    if not raw:
        return {"url": "", "error": "empty", "findings": [], "score": 0,
                "severity": "NONE", "verdict": "clean"}
    parsed = urlsplit(raw if "://" in raw else "http://" + raw)
    host = (parsed.hostname or "").lower()
    findings: List[Dict[str, Any]] = []

    def add(rule: str, score: int, detail: str, **ev: Any) -> None:
        findings.append({"rule": rule, "score": score,
                         "severity": "HIGH" if score >= 60 else ("MEDIUM" if score >= 30 else "LOW"),
                         "detail": detail, "evidence": ev})

    if parsed.username or parsed.password:
        add("url_userinfo", 60,
            f"URL 带用户信息（{parsed.username}@）：真实主机是 '{host}'，常用来冒充品牌",
            username=parsed.username, host=host)

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        add("url_ip_host", 35, f"URL 主机是 IP 字面量：{host}", host=host)

    if "xn--" in host or any(ord(ch) > 127 for ch in host):
        add("url_punycode", 50, f"国际化域名 / punycode：{host}（同形字仿冒风险）", host=host)

    port = parsed.port or ""
    if str(port) not in _OK_PORTS and str(port) != "":
        add("url_nonstandard_port", 25, f"非标准端口 {port}：{host}", port=port)

    labels = [x for x in host.split(".") if x]
    reg = registrable_domain(host)
    if len(labels) >= _MAX_SUBDOMAINS + 1:
        add("url_many_subdomains", 20,
            f"子域过多（{len(labels) - 2} 层）：{host}", host=host)

    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        add("url_suspicious_tld", 25, f"高滥用 TLD '.{tld}'：{host}", tld=tld)

    # 品牌冒用 / typosquat
    if not is_ip and reg:
        reg_label = reg.split(".")[0]
        for brand, allowed in BRAND_DOMAINS.items():
            if brand in host and not any(reg == a or reg.endswith("." + a) for a in allowed):
                add("url_brand_impersonation", 65,
                    f"品牌 '{brand}' 出现在 {host}，但注册域是 '{reg}'（不是该品牌）",
                    brand=brand, host=host, registrable=reg)
            # typosquat：注册域的主标签与品牌差一个字母
            if _levenshtein_le1(reg_label, brand):
                add("url_typosquat", 55,
                    f"注册域 '{reg}' 与品牌 '{brand}' 仅差一个字符（typosquat）",
                    brand=brand, registrable=reg)

    # IOC
    iocs = {str(d).strip().lower().strip(".") for d in (ioc_domains or []) if d}
    if iocs:
        hit = next((d for d in iocs if host == d or host.endswith("." + d)), None)
        if hit:
            add("url_ioc_hit", 80, f"域名命中已知恶意 IOC：{hit}", ioc=hit)

    score = min(100, sum(int(f["score"]) for f in findings))
    sev = "HIGH" if score >= 60 else ("MEDIUM" if score >= 30 else ("LOW" if score else "NONE"))
    verdict = "malicious" if score >= 60 else ("suspicious" if score >= 30 else "clean")
    return {"url": raw, "host": host, "registrable": reg, "findings": findings,
            "score": score, "severity": sev, "verdict": verdict}
