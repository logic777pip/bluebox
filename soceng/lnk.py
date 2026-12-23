#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""soceng/lnk.py — .lnk（Windows Shell Link）解析 + 可疑判定。

APT 最常用的社工投递之一就是「一个看起来是 PDF/发票 的 .lnk」——点开是
powershell -enc / mshta http://… / cmd /c ...。本模块做两件事：

  1. **解析**（MS-SHLLINK 二进制，纯标准库）：LinkFlags → 跳 LinkTargetIDList /
     LinkInfo → 读 StringData（NAME_STRING / RELATIVE_PATH / WORKING_DIR /
     COMMAND_LINE_ARGUMENTS / ICON_LOCATION）。
  2. **判定**（通用行为判据，不是查杀名单）：
       lnk_exec_chain        命令行/目标里出现「解释器/加载器」（powershell/mshta/…）
       lnk_hidden_window     参数里带隐藏窗口（-w hidden / -windowstyle hidden / conhost）
       lnk_encoded_command   参数里带 -enc / -EncodedCommand / FromBase64String
       lnk_suspect_target    目标落在 Temp/Downloads/Public 等非常规位置
       lnk_script_target     目标是脚本（bat/cmd/vbs/js/hta/ps1）
       lnk_long_args         参数异常长（> 300，塞了下文）
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Dict, List, Optional

__all__ = ["parse_lnk", "analyze_lnk", "analyze_lnk_bytes"]

_HDR_SIZE = 0x4C

# LinkFlags
F_ID_LIST = 0x00000001
F_LINK_INFO = 0x00000002
F_NAME = 0x00000004
F_RELATIVE = 0x00000008
F_WORKING_DIR = 0x00000010
F_ARGUMENTS = 0x00000020
F_ICON = 0x00000040
F_UNICODE = 0x00000080

_EXEC_TOKENS = ("powershell", "pwsh", "cmd.exe", "cmd /c", "mshta", "rundll32",
                "regsvr32", "wscript", "cscript", "certutil", "bitsadmin",
                "msiexec", "forfiles", "conhost", "explorer.exe ", "wt.exe")
_HIDDEN_TOKENS = ("-w hidden", "-windowstyle hidden", "-window hidden",
                  "conhost.exe --headless", "-nop -w", " /min ", "-noninteractive")
_ENCODE_TOKENS = ("-enc ", "-encodedcommand", "-e ", "frombase64string",
                  "convert::frombase64string")
_SUSPECT_DIRS = ("\\temp\\", "\\tmp\\", "\\downloads\\", "\\public\\",
                 "\\programdata\\", "\\appdata\\local\\temp", "\\recycle")
_SCRIPT_EXTS = (".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
                ".ps1", ".scr", ".pif", ".com")


def _read_string(data: bytes, off: int, unicode_flag: bool) -> tuple:
    """读一个 CountedString：2 字节字符数 + (unicode? 2字节/字符 : 1字节/字符)。"""
    if off + 2 > len(data):
        return "", off
    n = struct.unpack_from("<H", data, off)[0]
    off += 2
    if n == 0:
        return "", off
    if unicode_flag:
        end = off + n * 2
        s = data[off:end].decode("utf-16le", "replace")
        return s, min(end, len(data))
    end = off + n
    s = data[off:end].decode("latin-1", "replace")
    return s, min(end, len(data))


def parse_lnk(data: bytes) -> Dict[str, Any]:
    """尽力解析 .lnk。返回 dict（解析不了的字段为空串）。"""
    out: Dict[str, Any] = {"header_ok": False, "flags": 0, "name": "", "relative_path": "",
                           "working_dir": "", "arguments": "", "icon_location": "",
                           "target": ""}
    if len(data) < _HDR_SIZE:
        return out
    hdr_size = struct.unpack_from("<I", data, 0)[0]
    if hdr_size != _HDR_SIZE:
        return out
    out["header_ok"] = True
    flags = struct.unpack_from("<I", data, 20)[0]
    out["flags"] = flags
    uni = bool(flags & F_UNICODE)
    off = _HDR_SIZE

    if flags & F_ID_LIST:                       # LinkTargetIDList: 2 字节长度 + 列表
        if off + 2 <= len(data):
            sz = struct.unpack_from("<H", data, off)[0]
            off += 2 + sz
    if flags & F_LINK_INFO:                     # LinkInfo: 4 字节长度
        if off + 4 <= len(data):
            sz = struct.unpack_from("<I", data, off)[0]
            off += max(0, sz)
    # StringData 顺序固定：Name → RelativePath → WorkingDir → Arguments → IconLocation
    for bit, key in ((F_NAME, "name"), (F_RELATIVE, "relative_path"),
                     (F_WORKING_DIR, "working_dir"), (F_ARGUMENTS, "arguments"),
                     (F_ICON, "icon_location")):
        if flags & bit and off < len(data):
            s, off = _read_string(data, off, uni)
            out[key] = s

    # 目标尝试：RelativePath 优先；否则从 arguments / working_dir 里猜
    tgt = (out["relative_path"] or "").strip()
    if not tgt:
        tgt = out["working_dir"]
    out["target"] = tgt
    return out


def analyze_lnk_bytes(data: bytes, *, name: str = "") -> Dict[str, Any]:
    """对 .lnk 内容做可疑判定。返回 {"findings":[...], "score":int, "severity":str, "parsed":{...}}"""
    parsed = parse_lnk(data)
    findings: List[Dict[str, Any]] = []

    def add(rule: str, score: int, sev: str, detail: str, **ev: Any) -> None:
        findings.append({"rule": rule, "score": score, "severity": sev,
                         "detail": detail, "evidence": ev})

    args = (parsed.get("arguments") or "")
    tgt = (parsed.get("target") or "")
    cmdline = (tgt + " " + args).lower()

    hit_exec = next((t for t in _EXEC_TOKENS if t in cmdline), None)
    if hit_exec:
        add("lnk_exec_chain", 45, "HIGH",
            f".lnk 命令行里出现解释器/加载器 '{hit_exec}'：{cmdline[:160]}",
            token=hit_exec, cmdline=cmdline[:300])
    hit_hidden = next((t for t in _HIDDEN_TOKENS if t in cmdline), None)
    if hit_hidden:
        add("lnk_hidden_window", 30, "HIGH",
            f".lnk 命令行带隐藏窗口参数 '{hit_hidden.strip()}'", token=hit_hidden)
    hit_enc = next((t for t in _ENCODE_TOKENS if t in cmdline), None)
    if hit_enc:
        add("lnk_encoded_command", 35, "HIGH",
            f".lnk 命令行带编码命令参数 '{hit_enc.strip()}'", token=hit_enc)

    tl = tgt.lower()
    if any(d in tl for d in _SUSPECT_DIRS):
        add("lnk_suspect_target", 25, "MEDIUM",
            f".lnk 目标位于非常规目录：{tgt[:160]}", target=tgt[:200])
    if tl.endswith(_SCRIPT_EXTS) or any(s in tl for s in _SCRIPT_EXTS):
        add("lnk_script_target", 30, "MEDIUM",
            f".lnk 目标是脚本类文件：{tgt[:160]}", target=tgt[:200])
    if len(args) > 300:
        add("lnk_long_args", 20, "MEDIUM",
            f".lnk 参数过长（{len(args)} 字符）—— 常见于内嵌 payload", args_len=len(args))

    score = min(100, sum(f["score"] for f in findings))
    sev = "HIGH" if score >= 60 else ("MEDIUM" if score >= 30 else ("LOW" if score else "NONE"))
    return {"name": name, "findings": findings, "score": score, "severity": sev,
            "parsed": parsed}


def analyze_lnk(path: str) -> Dict[str, Any]:
    data = Path(path).read_bytes()
    return analyze_lnk_bytes(data, name=Path(path).name)
