#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lowlevel/dma.py — DMA（Thunderbolt / PCIe 直读内存）攻击面检测。

DMA 攻击：恶意设备通过 Thunderbolt / PCIe 直接读写物理内存，绕过操作系统权限
（可窃取凭据、解 BitLocker、篡改内核内存）。检测信号：

  1. 新的 Thunderbolt / USB4 设备接入 → 高
  2. 新的 PCI 设备（且无内核 DMA 保护）→ 中/高
  3. 安全姿势：内核 DMA 保护（Kernel DMA Protection）关闭 → 中（基线告警）

Windows 读注册表 `HKLM\\SYSTEM\\CurrentControlSet\\Enum\\PCI|USB4` 与
`HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\KernelDmaProtection`。
"""

from __future__ import annotations

import sys
from typing import Any, Dict, Iterable, List

__all__ = [
    "snapshot_pci", "kernel_dma_protection_status", "detect_dma",
    "is_thunderbolt", "device_allowed",
]


def _norm(props: Dict[str, Any]) -> Dict[str, str]:
    return {str(k).lower(): str(v) for k, v in (props or {}).items()}


def is_thunderbolt(props: Dict[str, Any]) -> bool:
    p = _norm(props)
    blob = " ".join(str(p.get(k, "")) for k in (
        "devicedesc", "friendlyname", "class", "service")).lower()
    return any(k in blob for k in ("thunderbolt", "usb4", "雷电"))


def device_allowed(dev_id: str, props: Dict[str, Any], allowed: Iterable[str] = ()) -> bool:
    did = str(dev_id).upper()
    blob = " ".join([did] + [str(v).upper() for v in (props or {}).values()])
    for a in allowed or ():
        s = str(a).upper().strip()
        if s and (s == did or s in blob):
            return True
    return False


def snapshot_pci() -> Dict[str, Dict[str, str]]:
    if sys.platform != "win32":
        return {}
    try:
        import winreg  # noqa: PLC0415
    except Exception:  # noqa: BLE001
        return {}
    from security.win_compat import open_hklm  # noqa: PLC0415
    out: Dict[str, Dict[str, str]] = {}

    def walk(path: str, prefix: str) -> None:
        k = open_hklm(path)
        if k is None:
            return
        try:
            i = 0
            while True:
                try:
                    dev = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                try:
                    dk = winreg.OpenKey(k, dev)
                except OSError:
                    continue
                try:
                    j = 0
                    while True:
                        try:
                            inst = winreg.EnumKey(dk, j)
                        except OSError:
                            break
                        j += 1
                        try:
                            ik = winreg.OpenKey(dk, inst)
                        except OSError:
                            continue
                        props: Dict[str, str] = {}
                        for name in ("DeviceDesc", "Mfg", "Class", "Service", "FriendlyName"):
                            try:
                                val, _ = winreg.QueryValueEx(ik, name)
                                props[name] = str(val)
                            except OSError:
                                pass
                        ik.Close()
                        if props:
                            out[f"{prefix}{dev}\\{inst}"] = props
                finally:
                    dk.Close()
        finally:
            k.Close()

    # Win10 1803+ 与 Win11 均有 USB4 枚举键（旧 Win10 没有也不影响，Enum\PCI 总能拿到）
    walk(r"SYSTEM\CurrentControlSet\Enum\PCI", "PCI\\")
    walk(r"SYSTEM\CurrentControlSet\Enum\USB4", "USB4\\")
    return out


def kernel_dma_protection_status() -> Dict[str, Any]:
    """返回 {'status': 'enabled'|'disabled'|'unknown', 'raw': ...}。

    该键 Win10 1803（17134）才引入；更旧版本或 Legacy BIOS 返回 unknown（不报错）。
    """
    if sys.platform != "win32":
        return {"status": "unknown", "raw": "non-windows"}
    from security.win_compat import os_info, reg_read  # noqa: PLC0415
    info = os_info()
    if not info.supports_kernel_dma_protection:
        return {"status": "unknown",
                "raw": f"kernel DMA protection key not available on build {info.build}"}
    paths = [
        (r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\KernelDmaProtection", "Enabled"),
        (r"SYSTEM\CurrentControlSet\Control\DmaSecurity", "KernelDmaProtectionEnabled"),
    ]
    for path, value in paths:
        val = reg_read(path, value)
        if val is not None:
            try:
                return {"status": "enabled" if int(val) else "disabled",
                        "raw": f"{path}\\{value}={val}"}
            except (TypeError, ValueError):
                continue
    return {"status": "unknown", "raw": "registry key absent"}


def detect_dma(prev: Dict[str, Dict[str, str]], curr: Dict[str, Dict[str, str]],
               dma_status: str = "unknown",
               allowed: Iterable[str] = ()) -> List[Dict[str, Any]]:
    """对比 PCI/Thunderbolt 快照（纯函数）。"""
    findings: List[Dict[str, Any]] = []
    prev = prev or {}
    curr = curr or {}

    if str(dma_status).lower() == "disabled":
        findings.append({
            "kind": "dma", "rule": "kernel_dma_protection_disabled", "severity": "MEDIUM",
            "detail": "内核 DMA 保护（Kernel DMA Protection）未启用；接入雷雳/PCIe 设备可直接读写内存",
            "evidence": {"dma_status": dma_status, "signal": "posture"},
        })

    for dev_id in sorted(set(curr) - set(prev)):
        props = curr[dev_id]
        if device_allowed(dev_id, props, allowed):
            continue
        desc = str(props.get("DeviceDesc") or props.get("FriendlyName") or "")
        if is_thunderbolt(props):
            findings.append({
                "kind": "dma", "rule": "new_thunderbolt_device", "severity": "HIGH",
                "detail": f"出现新的 Thunderbolt/USB4 设备（DMA 攻击面）：{desc[:120]}",
                "evidence": {"device_id": dev_id, "desc": desc[:200],
                             "dma_status": dma_status, "signal": "new_thunderbolt"},
            })
        else:
            sev = "HIGH" if str(dma_status).lower() == "disabled" else "MEDIUM"
            findings.append({
                "kind": "dma", "rule": "new_pci_device", "severity": sev,
                "detail": f"出现新的 PCI 设备（可能是 DMA 设备）：{desc[:120]}",
                "evidence": {"device_id": dev_id, "desc": desc[:200],
                             "dma_status": dma_status, "signal": "new_pci"},
            })
    return findings
