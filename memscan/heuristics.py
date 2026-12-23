#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""memscan/heuristics.py — 内存**结构**判据（通用，不绑定任何 C2 家族）。

为什么要有它（而不是再往 rules.yaml 里加字符串）：
    「字符串规则」只能抓住已经在样本里见过的东西。换个没见过的家族、改个字符串
    就绕过了。**结构**不会变：一个进程的私有内存里凭空出现完整 PE 镜像、或 CLR
    元数据头，这件事本身就是「内存里在跑没落盘的代码」。

判据（全部基于读到的缓冲，纯 bytes，可单测）：
  mem_private_pe_image  私有提交内存里出现完整 PE（MZ + e_lfanew 合理 + "PE\\0\\0"）
                        → 反射加载 / 无文件落地 / 注入 module 的典型形态（HIGH）
  mem_dotnet_metadata   私有内存里出现 CLR 元数据签名 "BSJB" → 内存中加载的 .NET 程序集
                        （Cobalt Strike execute-assembly、各种 .NET loader 都走这条）（MEDIUM）

⚠ 注意误报边界：
  * 只对 **私有提交内存** 调用本模块（winmem 的 include_images=False 默认已保证）——
    镜像/DLL 区里的 PE 头是正常的。
  * Chromium/Electron 的 JIT 不会造 PE 头（那不是 RWX 问题，是结构问题），所以
    mem_private_pe_image 在浏览器进程上不会误报；但确有合法程序做内存里加载 .NET
    （单文件发布、部分.NET插件），所以 dotnet 那条只给 MEDIUM。
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List

__all__ = ["scan_buffer", "looks_like_pe", "HEURISTIC_RULES"]

HEURISTIC_RULES = ("mem_private_pe_image", "mem_dotnet_metadata")

_PE_HEADER_MAX = 0x1000          # e_lfanew 的合理上界（0x40~0x1000）
_DOTNET_SIG = b"BSJB"            # CLR metadata 头部签名


def looks_like_pe(data: bytes, off: int) -> bool:
    """在 data[off:] 处是否像一个完整 PE 镜像的开头。"""
    if off < 0 or off + 0x40 > len(data):
        return False
    if data[off:off + 2] != b"MZ":
        return False
    try:
        e_lfanew = struct.unpack_from("<I", data, off + 0x3C)[0]
    except struct.error:
        return False
    if not (0x40 <= e_lfanew <= _PE_HEADER_MAX):
        return False
    sig = off + e_lfanew
    if sig + 4 > len(data):
        return False
    return data[sig:sig + 4] == b"PE\x00\x00"


def scan_buffer(data: bytes, *, dotnet: bool = True) -> List[Dict[str, Any]]:
    """扫一段缓冲，返回命中的启发式（每条最多报一次）。"""
    out: List[Dict[str, Any]] = []
    if not data:
        return out

    idx = data.find(b"MZ")
    while idx >= 0:
        if looks_like_pe(data, idx):
            out.append({
                "rule": "mem_private_pe_image",
                "severity": "HIGH",
                "offset": int(idx),
                "description": "私有内存里出现完整 PE 镜像（MZ + PE 头）—— 反射加载/无文件落地的典型形态",
            })
            break
        idx = data.find(b"MZ", idx + 2)

    if dotnet:
        j = data.find(_DOTNET_SIG)
        if j >= 0:
            out.append({
                "rule": "mem_dotnet_metadata",
                "severity": "MEDIUM",
                "offset": int(j),
                "description": "私有内存里出现 CLR 元数据签名 BSJB —— 疑似内存中加载的 .NET 程序集",
            })
    return out
