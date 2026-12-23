#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""soceng/attachments.py — 邮件附件 / 文件投递风险判定（通用行为判据）。

判据（都不依赖「查杀名单」，只说清了「这是哪一类社工投递形态」）：
  att_double_extension    双扩展名（invoice.pdf.lnk / 合同.docx.exe）—— 最常见的伪装
  att_rlo_spoof           文件名含 RLO 字符（U+202E，反转显示顺序）
  att_dangerous_ext       危险扩展名（lnk/iso/img/vhd/hta/js/vbs/scr/ps1/bat…/docm/xlsm）
  att_macro_office        Office 文档含 VBA 宏（docm/xlsm 的 zip 里有 vbaProject.bin；旧格式含 VBA 流）
  att_container_image     ISO/VHD 容器（挂载后里面常是 lnk/exe —— 「无邮件正文」的投递）
  att_archive_dangerous   ZIP/7z 里含 lnk/exe/hta 等危险文件（**只看目录，不解压执行**）
  att_archive_encrypted   加密压缩包（绕过邮件网关扫描的经典手法）
  att_lnk_*               .lnk 文件的自有判据（soceng/lnk.py）
"""

from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any, Dict, List

from soceng.lnk import analyze_lnk_bytes

__all__ = ["analyze_attachment", "DANGEROUS_EXTS", "DOC_EXTS", "SEVERITY_OF"]

DANGEROUS_EXTS = {
    ".lnk", ".iso", ".img", ".vhd", ".vhdx", ".hta", ".js", ".jse", ".wsf", ".wsh",
    ".vbs", ".vbe", ".scr", ".pif", ".cpl", ".msc", ".jar", ".ps1", ".psm1",
    ".bat", ".cmd", ".com", ".reg", ".docm", ".xlsm", ".pptm", ".dotm", ".xlam",
    ".chm", ".lnk",
}

DOC_EXTS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".csv",
    ".rtf", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".zip", ".rar",
    ".7z",
}

_CONTAINER_IMAGE_EXTS = {".iso", ".img", ".vhd", ".vhdx"}
_ARCHIVE_EXTS = {".zip", ".jar"}
_OFFICE_OLE_EXTS = {".doc", ".xls", ".ppt"}

SEVERITY_OF = [(60, "HIGH"), (30, "MEDIUM"), (1, "LOW"), (0, "NONE")]


def _sev(score: int) -> str:
    for at, name in SEVERITY_OF:
        if score >= at:
            return name
    return "NONE"


def _verdict(score: int) -> str:
    if score >= 60:
        return "malicious"
    if score >= 30:
        return "suspicious"
    return "clean"


def analyze_attachment(path: str) -> Dict[str, Any]:
    p = Path(path)
    name = p.name
    findings: List[Dict[str, Any]] = []

    def add(rule: str, score: int, detail: str, **ev: Any) -> None:
        findings.append({"rule": rule, "score": score, "severity": _sev(score),
                         "detail": detail, "evidence": ev})

    low = name.lower()
    ext = p.suffix.lower()
    stem = low[:-len(ext)] if ext and low.endswith(ext) else low
    inner_ext = Path(stem).suffix.lower()

    # 1) 双扩展名
    if inner_ext in DOC_EXTS and ext in DANGEROUS_EXTS:
        add("att_double_extension", 60,
            f"双扩展名伪装：{name}（看起来是 {inner_ext}，实际是 {ext}）",
            inner_ext=inner_ext, ext=ext)
    # 2) RLO
    if "\u202e" in name or "\u202d" in name:
        add("att_rlo_spoof", 80, f"文件名含 RLO/反转控制字符：{name!r}")
    # 3) 危险扩展名
    if ext in DANGEROUS_EXTS:
        add("att_dangerous_ext", 45, f"危险扩展名 {ext}：{name}", ext=ext)
    # 4) 镜像容器
    if ext in _CONTAINER_IMAGE_EXTS:
        add("att_container_image", 40,
            f"镜像/磁盘容器 {ext}：挂载后通常内含 lnk/exe（常见「绕过附件扫描」投递）", ext=ext)

    # 5) 内容层（存在才看）
    if p.exists() and p.is_file():
        try:
            if ext == ".lnk":
                lb = analyze_lnk_bytes(p.read_bytes()[:65536], name=name)
                for f in lb.get("findings") or []:
                    findings.append(f)

            if ext in _ARCHIVE_EXTS and zipfile.is_zipfile(p):
                with zipfile.ZipFile(p) as zf:
                    infos = zf.infolist()
                    names = [i.filename for i in infos]
                    bad = [n for n in names
                           if Path(n).suffix.lower() in DANGEROUS_EXTS
                           or Path(Path(n).stem).suffix.lower() in DANGEROUS_EXTS]
                    if bad:
                        add("att_archive_dangerous", 55,
                            f"压缩包内含 {len(bad)} 个危险文件：{bad[:5]}",
                            count=len(bad), sample=bad[:10])
                    if any(getattr(i, "flag_bits", 0) & 0x1 for i in infos):
                        add("att_archive_encrypted", 30,
                            "压缩包含加密条目（可绕过网关扫描）")
                    if ext == ".zip" and any(
                            n.lower().replace("\\", "/").endswith("vbaproject.bin")
                            for n in names):
                        add("att_macro_office", 60,
                            "zip 内含 vbaProject.bin —— 疑似带宏的 Office 文档")
            elif ext in (".docm", ".xlsm", ".pptm", ".dotm", ".xlam") and zipfile.is_zipfile(p):
                with zipfile.ZipFile(p) as zf:
                    if any("vbaproject.bin" in n.lower() for n in zf.namelist()):
                        add("att_macro_office", 60,
                            f"Office 文档含 VBA 宏（vbaProject.bin）：{name}", ext=ext)
            elif ext in _OFFICE_OLE_EXTS:
                head = p.open("rb").read(2 * 1024 * 1024)
                if b"VBA" in head or b"_VBA_PROJECT" in head:
                    add("att_macro_office", 55,
                        f"旧格式 Office 文档含 VBA 宏流：{name}", ext=ext)
        except Exception as exc:  # noqa: BLE001
            findings.append({"rule": "att_inspect_error", "score": 0, "severity": "NONE",
                             "detail": f"内容检查失败：{type(exc).__name__}: {exc}",
                             "evidence": {}})

    score = min(100, sum(int(f.get("score") or 0) for f in findings))
    return {"path": str(p), "name": name, "size": p.stat().st_size if p.exists() else 0,
            "findings": findings, "score": score, "severity": _sev(score),
            "verdict": _verdict(score)}
