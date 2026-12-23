#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""soceng/usb.py — USB 投递面检查（只读，不执行任何文件）。

判据：
  usb_autorun         根目录有 autorun.inf（且 open=/shellexecute= → 更可疑）
  usb_root_lnk        根目录/深层有 .lnk 快捷方式（走 soceng.lnk 的判据）
  usb_dangerous_files 有危险扩展名（lnk/hta/js/vbs/bat/ps1/scr…）文件
  usb_double_extension 有双扩展名伪装
  usb_hidden_files    有隐藏属性文件（常见：病毒把 lnk/exe 设隐藏，只留一个可见快捷方式）
  usb_root_executable 根目录就有 exe
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List

from soceng.attachments import DANGEROUS_EXTS
from soceng.lnk import analyze_lnk

__all__ = ["analyze_usb"]

_AUTORUN_TOKENS = ("open=", "shellexecute", "useautoplay", "icon=")


def _is_hidden(p: Path) -> bool:
    if os.name == "nt":
        try:
            import ctypes  # noqa: PLC0415
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(p))
            if attrs in (-1, 0xFFFFFFFF):
                return False
            return bool(attrs & 0x2)        # FILE_ATTRIBUTE_HIDDEN
        except Exception:  # noqa: BLE001
            return False
    return p.name.startswith(".")


def analyze_usb(root: str, *, max_files: int = 5000) -> Dict[str, Any]:
    rp = Path(root)
    findings: List[Dict[str, Any]] = []

    def add(rule: str, score: int, detail: str, **ev: Any) -> None:
        findings.append({"rule": rule, "score": score,
                         "severity": "HIGH" if score >= 60 else ("MEDIUM" if score >= 30 else "LOW"),
                         "detail": detail, "evidence": ev})

    if not rp.exists():
        return {"root": str(rp), "error": "path not found", "files_scanned": 0,
                "findings": [], "score": 0, "severity": "NONE", "verdict": "clean"}

    # 1) autorun.inf
    auto = rp / "autorun.inf"
    if auto.exists():
        try:
            txt = auto.read_text(encoding="utf-8", errors="replace").lower()
        except OSError:
            txt = ""
        if any(t in txt for t in _AUTORUN_TOKENS):
            add("usb_autorun", 60, "USB 根目录有 autorun.inf 且含自启动指令", file=str(auto))
        else:
            add("usb_autorun", 30, "USB 根目录有 autorun.inf", file=str(auto))

    # 2) 遍历文件
    scanned = 0
    lnks: List[str] = []
    dangerous: List[str] = []
    double_ext: List[str] = []
    hidden_n = 0
    root_exe: List[str] = []
    for dirpath, _dirs, files in os.walk(rp):
        for fn in files:
            if scanned >= max_files:
                break
            p = Path(dirpath) / fn
            scanned += 1
            low = fn.lower()
            ext = p.suffix.lower()
            if ext == ".lnk":
                lnks.append(str(p))
            if ext in DANGEROUS_EXTS:
                dangerous.append(str(p))
            stem_ext = Path(low[:-len(ext)]).suffix.lower() if ext else ""
            if stem_ext in (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".txt") \
                    and ext in DANGEROUS_EXTS:
                double_ext.append(str(p))
            if _is_hidden(p):
                hidden_n += 1
            if Path(dirpath) == rp and ext in (".exe", ".scr", ".com"):
                root_exe.append(str(p))
        if scanned >= max_files:
            break

    for lnk in lnks[:50]:
        try:
            r = analyze_lnk(lnk)
        except Exception:  # noqa: BLE001
            continue
        for f in r.get("findings") or []:
            f2 = dict(f)
            f2["evidence"] = dict(f.get("evidence") or {}, file=lnk)
            f2["detail"] = f"[{Path(lnk).name}] {f.get('detail')}"
            findings.append(f2)

    if lnks:
        add("usb_root_lnk", min(40, 15 + 5 * len(lnks)),
            f"U 盘里有 {len(lnks)} 个 .lnk 快捷方式（常见为「点它就跑 powershell/mshta」）",
            count=len(lnks), sample=lnks[:5])
    if dangerous:
        add("usb_dangerous_files", min(60, 25 + 8 * len(dangerous)),
            f"U 盘里有 {len(dangerous)} 个危险扩展名文件：{dangerous[:5]}",
            count=len(dangerous), sample=dangerous[:10])
    if double_ext:
        add("usb_double_extension", 45,
            f"双扩展名伪装文件：{double_ext[:5]}", count=len(double_ext), sample=double_ext[:5])
    if hidden_n:
        add("usb_hidden_files", 25, f"U 盘里有 {hidden_n} 个隐藏属性文件", count=hidden_n)
    if root_exe:
        add("usb_root_executable", 35,
            f"U 盘根目录直接放可执行文件：{root_exe[:5]}", count=len(root_exe))

    score = min(100, sum(int(f.get("score") or 0) for f in findings))
    sev = "HIGH" if score >= 60 else ("MEDIUM" if score >= 30 else ("LOW" if score else "NONE"))
    verdict = "malicious" if score >= 60 else ("suspicious" if score >= 30 else "clean")
    return {"root": str(rp), "files_scanned": scanned, "findings": findings,
            "score": score, "severity": sev, "verdict": verdict}
