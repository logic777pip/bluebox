#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lowlevel/firmware.py — UEFI / 固件 / 引导链完整性（evil maid 类攻击）。

检测信号：
  1. Secure Boot 被关闭 → 高（可加载未签名引导组件）
  2. 启动选项里出现测试签名 / 禁用完整性校验（TESTSIGNING / NOINTEGRITYCHECKS /
     DISABLE_INTEGRITY_CHECKS / DEBUG）→ 中
  3. 引导关键文件哈希相对基线变化（ntoskrnl / winload / bootmgfw / bootmgr）→ 高

快照读取在 Windows 用注册表 + 文件哈希（只读）；检测是纯函数，便于离线单测。
"""

from __future__ import annotations

import hashlib
import os
import sys
from typing import Any, Dict, List, Optional

__all__ = [
    "secure_boot_status", "boot_flags", "boot_artifact_hashes",
    "detect_firmware", "hvci_status", "SUSPICIOUS_BOOT_FLAGS",
]

SUSPICIOUS_BOOT_FLAGS = ("TESTSIGNING", "NOINTEGRITYCHECKS", "DISABLE_INTEGRITY_CHECKS",
                         "DISABLE_INTEGRITY_CHECKS ", "DEBUG", "PAE", "NOEXECUTE")


def secure_boot_status() -> str:
    """'enabled' | 'disabled' | 'unknown'（非 Windows / Legacy BIOS → unknown）。

    Win11 强制 UEFI + Secure Boot（键必存在）；Win10 可能是 Legacy BIOS/MBR→ unknown。
    """
    if sys.platform != "win32":
        return "unknown"
    from security.win_compat import reg_read  # noqa: PLC0415
    val = reg_read(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")
    if val is None:
        return "unknown"
    try:
        return "enabled" if int(val) else "disabled"
    except (TypeError, ValueError):
        return "unknown"


def boot_flags() -> List[str]:
    """读取 SystemStartOptions，返回命中的可疑启动标志。"""
    if sys.platform != "win32":
        return []
    from security.win_compat import reg_read  # noqa: PLC0415
    val = reg_read(r"SYSTEM\CurrentControlSet\Control", "SystemStartOptions")
    if not val:
        return []
    text = str(val or "").upper()
    hit = []
    for flag in SUSPICIOUS_BOOT_FLAGS:
        f = flag.strip()
        if f and f in text.split():
            hit.append(f)
    return sorted(set(hit))


def hvci_status() -> str:
    """HVCI / 内存完整性状态（Win10 2004+、Win11 可读）：'enabled'|'disabled'|'unknown'。"""
    if sys.platform != "win32":
        return "unknown"
    from security.win_compat import os_info, reg_read  # noqa: PLC0415
    if not os_info().supports_hvci:
        return "unknown"
    val = reg_read(
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled")
    if val is None:
        return "unknown"
    try:
        return "enabled" if int(val) else "disabled"
    except (TypeError, ValueError):
        return "unknown"


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def boot_artifact_hashes() -> Dict[str, str]:
    """对存在的引导关键文件做 SHA-256（只读；无权限的文件跳过，不猜）。"""
    if sys.platform != "win32":
        return {}
    root = os.environ.get("SystemRoot", r"C:\Windows")
    cands = [
        os.path.join(root, "System32", "ntoskrnl.exe"),
        os.path.join(root, "System32", "winload.exe"),
        os.path.join(root, "System32", "winload.efi"),
        os.path.join(root, "Boot", "EFI", "bootmgfw.efi"),
        os.path.join(root, "System32", "bootmgr"),
        os.path.join(os.path.dirname(root), "bootmgr"),
        os.path.join(os.path.dirname(root), "EFI", "Microsoft", "Boot", "bootmgfw.efi"),
    ]
    out: Dict[str, str] = {}
    for p in cands:
        try:
            if os.path.isfile(p):
                out[p] = _sha256(p)
        except (OSError, PermissionError):
            continue
    return out


def detect_firmware(posture: str, flags: List[str],
                    prev_hashes: Optional[Dict[str, str]],
                    curr_hashes: Dict[str, str],
                    report_posture: bool = True) -> List[Dict[str, Any]]:
    """纯函数：结合姿势、启动标志、引导文件哈希变化给出发现。"""
    out: List[Dict[str, Any]] = []

    if report_posture and str(posture).lower() == "disabled":
        out.append({
            "kind": "firmware", "rule": "secure_boot_disabled", "severity": "HIGH",
            "detail": "Secure Boot 已关闭：可加载未签名引导组件/驱动（evil maid 风险）",
            "evidence": {"secure_boot": posture, "signal": "posture"},
        })

    flags_hit = [f for f in (flags or []) if str(f).strip()]
    if flags_hit:
        out.append({
            "kind": "firmware", "rule": "boot_test_flags", "severity": "MEDIUM",
            "detail": f"启动选项含可疑标志：{', '.join(str(f) for f in flags_hit)}",
            "evidence": {"flags": list(flags_hit), "signal": "boot_flags"},
        })

    if prev_hashes:
        for path, cur in (curr_hashes or {}).items():
            old = prev_hashes.get(path)
            if old and old != cur:
                out.append({
                    "kind": "firmware", "rule": "boot_file_modified", "severity": "HIGH",
                    "detail": f"引导关键文件哈希变化：{path}",
                    "evidence": {"path": path, "before": old[:16], "after": str(cur)[:16],
                                 "signal": "hash_change"},
                })
    return out
