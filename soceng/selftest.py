#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""soceng/selftest.py — 社工防御自检（全部用合成夹具，不依赖真实样本）。"""

from __future__ import annotations

import json
import struct
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List

from soceng.attachments import analyze_attachment
from soceng.lnk import analyze_lnk_bytes, parse_lnk
from soceng.urls import analyze_url
from soceng.usb import analyze_usb

__all__ = ["run_selftest", "build_lnk"]


def build_lnk(*, relative_path: str = "", working_dir: str = "",
              arguments: str = "") -> bytes:
    """构造一个最小可用的 .lnk（HeaderSize=0x4C + LinkFlags + StringData(Unicode)）。"""
    flags = 0x80  # IsUnicode
    body = b""
    if relative_path:
        flags |= 0x08
        body += struct.pack("<H", len(relative_path)) + relative_path.encode("utf-16le")
    if working_dir:
        flags |= 0x10
        body += struct.pack("<H", len(working_dir)) + working_dir.encode("utf-16le")
    if arguments:
        flags |= 0x20
        body += struct.pack("<H", len(arguments)) + arguments.encode("utf-16le")
    hdr = bytearray(0x4C)
    struct.pack_into("<I", hdr, 0, 0x4C)
    struct.pack_into("<I", hdr, 20, flags)
    return bytes(hdr) + body


def run_selftest() -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    def chk(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail)})

    tmp = Path(tempfile.mkdtemp(prefix="bt-soceng-"))

    # ---------------- lnk ----------------
    raw = build_lnk(relative_path=r"C:\Program Files\App\app.exe", arguments="--open")
    p = parse_lnk(raw)
    chk("lnk 解析：相对路径/参数可读",
        p.get("header_ok") and p.get("relative_path", "").endswith("app.exe")
        and p.get("arguments") == "--open", str(p))

    bad = build_lnk(relative_path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    arguments="-nop -w hidden -enc SQBFAFgA")
    r = analyze_lnk_bytes(bad, name="invoice.pdf.lnk")
    rules = {f["rule"] for f in r["findings"]}
    chk("lnk 可疑：exec/hidden/encoded 三条命中",
        {"lnk_exec_chain", "lnk_hidden_window", "lnk_encoded_command"} <= rules
        and r["score"] >= 60, f"{rules} score={r['score']}")
    r2 = analyze_lnk_bytes(raw, name="ok.lnk")
    chk("lnk 正常：不误报", r2["findings"] == [], str(r2["findings"]))

    # ---------------- 附件 ----------------
    f1 = tmp / "invoice.pdf.lnk"
    f1.write_bytes(bad)
    a1 = analyze_attachment(str(f1))
    r1 = {f["rule"] for f in a1["findings"]}
    chk("附件：双扩展名 + 危险扩展 + lnk 特征",
        {"att_double_extension", "att_dangerous_ext"} <= r1 and a1["verdict"] == "malicious",
        f"{r1} score={a1['score']}")

    f2 = tmp / "invoice.docm"
    with zipfile.ZipFile(f2, "w") as zf:
        zf.writestr("word/vbaProject.bin", b"\x00" * 16)
    a2 = analyze_attachment(str(f2))
    chk("附件：docm 宏（vbaProject.bin）命中",
        any(f["rule"] == "att_macro_office" for f in a2["findings"]), str(a2["findings"]))

    f3 = tmp / "files.zip"
    with zipfile.ZipFile(f3, "w") as zf:
        zf.writestr("payload.lnk", bad)
        zf.writestr("readme.txt", "hi")
    a3 = analyze_attachment(str(f3))
    chk("附件：zip 内含 .lnk 命中",
        any(f["rule"] == "att_archive_dangerous" for f in a3["findings"]), str(a3["findings"]))

    f4 = tmp / "report.pdf"
    f4.write_bytes(b"%PDF-1.4\nhello")
    a4 = analyze_attachment(str(f4))
    chk("附件：普通 pdf 不误报", a4["score"] == 0 and a4["verdict"] == "clean",
        f"{a4['score']} {a4['findings']}")

    f5 = tmp / ("inv\u202e_gnp.exe")
    try:
        f5.write_bytes(b"MZ" + b"\x00" * 64)
        a5 = analyze_attachment(str(f5))
        chk("附件：RLO 字符命中", any(f["rule"] == "att_rlo_spoof" for f in a5["findings"]),
            str(a5["findings"]))
    except OSError as exc:
        chk("附件：RLO 字符命中", False, f"无法创建含 RLO 的文件: {exc}")

    # ---------------- URL ----------------
    u1 = analyze_url("http://microsoft.com.evil-login.top/login")
    r1u = {f["rule"] for f in u1["findings"]}
    chk("URL：品牌冒用 + 可疑 TLD",
        {"url_brand_impersonation", "url_suspicious_tld"} <= r1u and u1["verdict"] == "malicious",
        f"{r1u} score={u1['score']}")
    u2 = analyze_url("http://paypal.com@evil.example/accounts")
    chk("URL：userinfo 欺骗命中",
        any(f["rule"] == "url_userinfo" for f in u2["findings"]), str(u2["findings"]))
    u3 = analyze_url("http://203.0.113.77/login")
    chk("URL：IP 主机命中", any(f["rule"] == "url_ip_host" for f in u3["findings"]),
        str(u3["findings"]))
    u4 = analyze_url("http://xn--80ak6aa92e.com/")
    chk("URL：punycode 命中", any(f["rule"] == "url_punycode" for f in u4["findings"]),
        str(u4["findings"]))
    u5 = analyze_url("https://www.microsoft.com/en-us/")
    chk("URL：正规微软链接不误报", u5["score"] == 0, f"{u5['score']} {u5['findings']}")
    u6 = analyze_url("http://microsooft.com/login")
    chk("URL：typosquat 命中", any(f["rule"] == "url_typosquat" for f in u6["findings"]),
        str(u6["findings"]))
    u7 = analyze_url("http://evil-c2.test/x", ioc_domains=["evil-c2.test"])
    chk("URL：IOC 命中", any(f["rule"] == "url_ioc_hit" for f in u7["findings"])
        and u7["verdict"] == "malicious", str(u7["findings"]))

    # ---------------- USB ----------------
    usb = tmp / "usb"
    usb.mkdir()
    (usb / "autorun.inf").write_text("[AutoRun]\nopen=setup.exe\n", encoding="utf-8")
    (usb / "setup.exe").write_bytes(b"MZ" + b"\x00" * 64)
    (usb / "发票.lnk").write_bytes(bad)
    (usb / "readme.txt").write_text("hi", encoding="utf-8")
    r_usb = analyze_usb(str(usb))
    ru = {f["rule"] for f in r_usb["findings"]}
    chk("USB：autorun + lnk + 根目录 exe 命中",
        {"usb_autorun", "usb_root_lnk", "usb_root_executable"} <= ru, str(ru))

    clean = tmp / "clean_usb"
    clean.mkdir()
    (clean / "photo.jpg").write_bytes(b"\xff\xd8\xff")
    rc = analyze_usb(str(clean))
    chk("USB：干净目录不误报", rc["score"] == 0, f"{rc['score']} {rc['findings']}")

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {"passed": passed, "failed": failed, "total": len(checks), "checks": checks}


if __name__ == "__main__":
    r = run_selftest()
    print(json.dumps(r, ensure_ascii=False, indent=2))
    raise SystemExit(0 if r["failed"] == 0 else 1)
