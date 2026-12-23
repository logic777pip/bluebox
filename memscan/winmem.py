#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""memscan/winmem.py — 用户态进程内存特征扫描（ctypes，只读）。

只做三件事，全部只读、不写内存：
  1. 遍历目标进程可读的已提交内存区域（VirtualQueryEx + ReadProcessMemory）
  2. 在内存中匹配规则特征（ASCII + UTF-16LE），每个 (规则, 进程) 只记第一次命中
  3. 额外报告「私有且 RWX」的大内存区域（反射加载/注入的常见指纹）

记录内容只有：pid / 进程名 / 规则 id / 级别 / 地址偏移 / 区域大小 —— **不落盘内存原文**。

注意：
  - 非 Windows 平台直接返回空结果（不猜）。
  - 无管理员权限时读系统进程会失败，函数会统计 skipped 而不是抛异常。
  - 自己进程与 pid 0/4 会自动跳过。
"""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RULES_PATH = PROJECT_ROOT / "memscan" / "rules.yaml"

from memscan import heuristics as _heur  # noqa: E402

__all__ = [
    "load_rules", "compile_rules", "find_hits", "scan_process", "scan_system",
    "DIAGNOSTIC_RULES", "DEFAULT_RULES_PATH",
]

# 用于自检的确定性规则（不进规则库，避免误报）
DIAGNOSTIC_RULES: List[Dict[str, Any]] = [{
    "id": "selftest-marker", "type": "string",
    "patterns": ["EICAR-MEMSCAN-TEST-STRING"], "severity": "HIGH",
    "description": "自检标记串",
}]

# ---- Win32 常量 ---- #
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000

PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100

_READABLE_PROTECT = (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                     PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)

DEFAULT_MAX_REGION_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 512 * 1024 * 1024
DEFAULT_CHUNK_BYTES = 2 * 1024 * 1024
_OVERLAP = 256


# ============================================================================ #
# 规则加载 / 编译
# ============================================================================ #
def load_rules(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    p = Path(path) if path else DEFAULT_RULES_PATH
    if not p.exists():
        return []
    try:
        import yaml  # noqa: PLC0415
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001
        return []
    rules = raw.get("rules") or []
    out: List[Dict[str, Any]] = []
    for r in rules:
        if not isinstance(r, dict) or not r.get("id") or not r.get("patterns"):
            continue
        out.append({
            "id": str(r["id"]),
            "type": str(r.get("type") or "string"),
            "patterns": list(r.get("patterns") or []),
            "severity": str(r.get("severity") or "MEDIUM").upper(),
            "description": str(r.get("description") or ""),
        })
    return out


def compile_rules(rules: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """把规则编译成可匹配形式：string → ASCII + UTF-16LE 字节串；regex → 字节正则。"""
    out: List[Dict[str, Any]] = []
    for r in rules:
        pats: List[Any] = []
        if str(r.get("type") or "string") == "regex":
            for p in r.get("patterns") or []:
                try:
                    pats.append(re.compile(str(p).encode("utf-8"), re.IGNORECASE))
                except re.error:
                    continue
        else:
            for p in r.get("patterns") or []:
                if isinstance(p, bytes):
                    pats.append(p)
                elif isinstance(p, str) and p:
                    pats.append(p.encode("utf-8", "ignore"))
                    pats.append(p.encode("utf-16le", "ignore"))
        if pats:
            out.append({"id": str(r.get("id")), "severity": str(r.get("severity") or "MEDIUM"),
                        "description": str(r.get("description") or ""), "patterns": pats})
    return out


def find_hits(data: bytes, compiled: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """在缓冲区中匹配已编译规则，返回每规则最多一个命中（带偏移）。"""
    hits: List[Dict[str, Any]] = []
    for rule in compiled:
        for pat in rule["patterns"]:
            try:
                if isinstance(pat, bytes):
                    idx = data.find(pat)
                else:
                    m = pat.search(data)
                    idx = m.start() if m else -1
            except (ValueError, TypeError):
                idx = -1
            if idx >= 0:
                hits.append({"rule": rule["id"], "severity": rule["severity"],
                             "offset": int(idx), "description": rule["description"]})
                break
    return hits


# ============================================================================ #
# Win32 绑定（惰性构建，仅 Windows）
# ============================================================================ #
_win32_cache: Optional[Dict[str, Any]] = None


def _win32() -> Optional[Dict[str, Any]]:
    global _win32_cache
    if _win32_cache is not None:
        return _win32_cache
    if sys.platform != "win32":
        return None
    try:
        import ctypes  # noqa: PLC0415
        from ctypes import wintypes  # noqa: PLC0415

        class MEMORY_BASIC_INFORMATION64(ctypes.Structure):
            _fields_ = [
                ("BaseAddress", ctypes.c_ulonglong),
                ("AllocationBase", ctypes.c_ulonglong),
                ("AllocationProtect", wintypes.DWORD),
                ("PartitionId", wintypes.WORD),
                ("RegionSize", ctypes.c_ulonglong),
                ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD),
                ("Type", wintypes.DWORD),
            ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
                                       ctypes.POINTER(MEMORY_BASIC_INFORMATION64),
                                       ctypes.c_size_t]
        k32.VirtualQueryEx.restype = ctypes.c_size_t
        k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                          ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        k32.ReadProcessMemory.restype = wintypes.BOOL

        _win32_cache = {"ctypes": ctypes, "k32": k32, "MBI": MEMORY_BASIC_INFORMATION64}
        return _win32_cache
    except Exception:  # noqa: BLE001
        return None


# ============================================================================ #
# 进程内存扫描
# ============================================================================ #
def _process_name(pid: int) -> str:
    try:
        import psutil  # noqa: PLC0415
        p = psutil.Process(pid)
        return p.name()
    except Exception:  # noqa: BLE001
        return "?"


def enable_debug_privilege() -> bool:
    """启用当前进程的 SeDebugPrivilege（管理员下调用）；Win10/Win11 均适用。

    不启用也能扫到本用户进程；启用后才能读其他用户/服务进程的内存（PPL 进程除外）。
    """
    if sys.platform != "win32":
        return False
    try:
        import ctypes  # noqa: PLC0415
        from ctypes import wintypes  # noqa: PLC0415

        class LUID(ctypes.Structure):
            _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

        class LUID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]

        class TOKEN_PRIVILEGES(ctypes.Structure):
            _fields_ = [("PrivilegeCount", wintypes.DWORD),
                        ("Privileges", LUID_AND_ATTRIBUTES * 1)]

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                              ctypes.POINTER(wintypes.HANDLE)]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR,
                                                   ctypes.POINTER(LUID)]
        advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL
        advapi32.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL,
                                                   ctypes.c_void_p, wintypes.DWORD,
                                                   ctypes.c_void_p, ctypes.c_void_p]
        advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL

        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(k32.GetCurrentProcess(), 0x0020 | 0x0008,
                                         ctypes.byref(token)):
            return False
        try:
            luid = LUID()
            if not advapi32.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid)):
                return False
            tp = TOKEN_PRIVILEGES()
            tp.PrivilegeCount = 1
            tp.Privileges[0].Luid = luid
            tp.Privileges[0].Attributes = 0x00000002  # SE_PRIVILEGE_ENABLED
            ok = advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)
            return bool(ok)
        finally:
            k32.CloseHandle(token)
    except Exception:  # noqa: BLE001
        return False


def scan_process(pid: int, rules: Sequence[Dict[str, Any]], *,
                 max_region_bytes: int = DEFAULT_MAX_REGION_BYTES,
                 max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
                 chunk_bytes: int = DEFAULT_CHUNK_BYTES,
                 detect_rwx: bool = True,
                 include_images: bool = False,
                 heuristics: bool = True,
                 own_process_name: Optional[str] = None) -> Dict[str, Any]:
    """扫描单个进程。返回 {pid, name, scanned_bytes, regions, findings, skipped, error}。

    include_images=False（默认）只扫 **私有提交内存**（堆/栈/私匪缓冲区）：
    DLL 镜像区里大量合法字符串（如 dbghelp.dll 导出 MiniDumpWriteDump、amsi.dll 的
    AmsiInitialize）会导致满屏误报，且纯镜像区占比大、扫描很慢。

    heuristics=True 时额外跑**结构启发式**（memscan/heuristics.py：私有内存里的 PE
    镜像 / CLR 元数据）—— 不依赖任何样本字符串，换个没见过的家族一样能命中。
    """
    result: Dict[str, Any] = {
        "pid": int(pid), "name": own_process_name or _process_name(pid),
        "scanned_bytes": 0, "regions": 0, "findings": [], "skipped": False, "error": None,
    }
    api = _win32()
    if api is None:
        result["error"] = "non-windows"
        return result
    ctypes = api["ctypes"]
    k32 = api["k32"]
    MBI = api["MBI"]

    # 允许两种输入：已编译规则（patterns 为 bytes/regex）或原始规则（patterns 为 str）
    first_pat = next(iter(rules[0].get("patterns", [])), None) if rules else None
    compiled = compile_rules(rules) if isinstance(first_pat, str) else list(rules)

    handle = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, int(pid))
    if not handle:
        handle = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, False,
                                 int(pid))
    if not handle:
        result["skipped"] = True
        result["error"] = f"OpenProcess failed (winerr={ctypes.get_last_error()})"
        return result

    seen_rules: set = set()
    rwx_reported = False
    try:
        addr = 0
        mbi = MBI()
        while True:
            q = k32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi),
                                   ctypes.sizeof(mbi))
            if not q:
                break
            base = int(mbi.BaseAddress or 0)
            size = int(mbi.RegionSize or 0)
            if size <= 0:
                break
            next_addr = base + size
            if next_addr <= addr:
                break
            addr = next_addr

            if mbi.State != MEM_COMMIT:
                continue
            prot = int(mbi.Protect or 0)
            base_prot = prot & 0xFF
            if prot & PAGE_GUARD or not (prot & _READABLE_PROTECT):
                continue
            # 默认只扫私有提交内存：镜像/映射区噪声大且拖慢扫描
            if not include_images and int(mbi.Type) != MEM_PRIVATE:
                continue

            result["regions"] += 1
            if (detect_rwx and not rwx_reported and mbi.Type == MEM_PRIVATE
                    and base_prot == PAGE_EXECUTE_READWRITE and size >= 64 * 1024):
                rwx_reported = True
                result["findings"].append({
                    "rule": "rwx_private_region", "severity": "MEDIUM",
                    "offset": 0, "region_size": size,
                    "address": f"0x{base:x}",
                    "description": f"进程私有 RWX 内存区（{size} 字节）—— 反射加载/注入常见指纹",
                })

            if size > max_region_bytes:
                size = max_region_bytes
            if result["scanned_bytes"] >= max_total_bytes:
                break

            offset = base
            end = base + size
            while offset < end:
                if result["scanned_bytes"] >= max_total_bytes:
                    break
                to_read = min(chunk_bytes, end - offset)
                buf = ctypes.create_string_buffer(to_read)
                got = ctypes.c_size_t(0)
                ok = k32.ReadProcessMemory(handle, ctypes.c_void_p(offset), buf, to_read,
                                           ctypes.byref(got))
                if not ok or got.value == 0:
                    break
                data = buf.raw[:got.value]
                result["scanned_bytes"] += got.value
                for hit in find_hits(data, compiled):
                    if hit["rule"] in seen_rules:
                        continue
                    seen_rules.add(hit["rule"])
                    result["findings"].append({
                        "rule": hit["rule"], "severity": hit["severity"],
                        "offset": int(offset + hit["offset"] - base),
                        "address": f"0x{offset + hit['offset']:x}",
                        "description": hit["description"],
                    })
                if heuristics:
                    for hh in _heur.scan_buffer(data):
                        if hh["rule"] in seen_rules:
                            continue
                        seen_rules.add(hh["rule"])
                        result["findings"].append({
                            "rule": hh["rule"], "severity": hh["severity"],
                            "offset": int(offset + hh["offset"] - base),
                            "address": f"0x{offset + hh['offset']:x}",
                            "description": hh["description"],
                        })
                advance = got.value - _OVERLAP if got.value > _OVERLAP else got.value
                if advance <= 0:
                    break
                offset += advance
    finally:
        try:
            k32.CloseHandle(handle)
        except Exception:  # noqa: BLE001
            pass
    return result


def scan_system(rules: Optional[Sequence[Dict[str, Any]]] = None, *,
                pids: Optional[Iterable[int]] = None,
                exclude_pids: Optional[Iterable[int]] = None,
                max_region_bytes: int = DEFAULT_MAX_REGION_BYTES,
                max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
                detect_rwx: bool = True,
                include_images: bool = False,
                heuristics: bool = True) -> Dict[str, Any]:
    """扫描系统全部进程（或指定 pids）；同时报告 OS 兼容信息（Win10/Win11）。"""
    from security.win_compat import capabilities, os_info  # noqa: PLC0415
    info = os_info()
    caps = capabilities(info)
    rules = list(rules) if rules is not None else load_rules()
    compiled = compile_rules(rules)
    os_block = {
        "friendly_name": info.friendly_name, "family": info.family, "build": info.build,
        "is_win10": info.is_win10, "is_win11": info.is_win11,
        "python_bits": info.python_bits,
    }
    if not caps.get("memscan_userland"):
        return {"findings": [], "count": 0, "scanned_processes": 0, "skipped_processes": 0,
                "scanned_bytes": 0, "enabled": False, "os": os_block,
                "warning": caps.get("memscan_userland_reason") or "当前平台不支持用户态内存扫描"}
    debug_priv = enable_debug_privilege()
    exclude = {os.getpid(), 0, 4}
    exclude.update(int(x) for x in (exclude_pids or []))
    targets: List[Tuple[int, str]] = []
    if pids is not None:
        for pid in pids:
            if int(pid) not in exclude:
                targets.append((int(pid), _process_name(int(pid))))
    else:
        try:
            import psutil  # noqa: PLC0415
            for p in psutil.process_iter(["pid", "name"]):
                try:
                    pid = int(p.info["pid"])
                    if pid in exclude:
                        continue
                    targets.append((pid, str(p.info.get("name") or "?")))
                except Exception:  # noqa: BLE001
                    continue
        except Exception:  # noqa: BLE001
            pass

    findings: List[Dict[str, Any]] = []
    scanned = 0
    skipped = 0
    total_bytes = 0
    for pid, name in targets:
        r = scan_process(pid, compiled, max_region_bytes=max_region_bytes,
                         max_total_bytes=max_total_bytes, detect_rwx=detect_rwx,
                         include_images=include_images, heuristics=heuristics,
                         own_process_name=name)
        if r.get("skipped"):
            skipped += 1
            continue
        scanned += 1
        total_bytes += int(r.get("scanned_bytes") or 0)
        for f in r.get("findings") or []:
            findings.append({**f, "pid": pid, "process": name})
    return {"findings": findings, "count": len(findings), "scanned_processes": scanned,
            "skipped_processes": skipped, "scanned_bytes": total_bytes,
            "enabled": True, "os": os_block, "debug_privilege": debug_priv,
            "warning": ("未启用 SeDebugPrivilege：无法读取其他用户/服务进程的内存"
                        if not debug_priv else "")}
