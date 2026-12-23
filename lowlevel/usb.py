#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lowlevel/usb.py — USB/HID 设备基线 + BadUSB 类检测。

BadUSB 的本质：设备**伪装成键盘/HID**（或先以存储形态出现、随后切换为 HID）注入按键。
因此检测信号是：

  1. 出现新的 HID / 键盘设备（未知 VID/PID，或不在白名单）→ 高
  2. 同一设备 ID 的类别从非键盘变成键盘（形态切换）→ 高
  3. 新的普通 USB 设备 → 低（仅基线变化）

检测是**纯函数**（prev/curr 快照对比），便于离线单测；真实快照在 Windows 读注册表
`HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USB` / `USBSTOR`，Linux 读 `/sys/bus/usb/devices`。
首次运行只建基线、不报设备变更（避免把已有设备全报一遍）。
"""

from __future__ import annotations

import sys
from typing import Any, Dict, Iterable, List, Tuple

__all__ = ["snapshot_usb", "detect_badusb", "is_keyboard", "is_hid", "device_allowed"]


def _norm(props: Dict[str, Any]) -> Dict[str, str]:
    return {str(k).lower(): str(v) for k, v in (props or {}).items()}


def is_hid(props: Dict[str, Any]) -> bool:
    p = _norm(props)
    blob = " ".join(str(p.get(k, "")) for k in (
        "devicedesc", "class", "service", "friendlyname", "product", "manufacturer")).lower()
    return any(k in blob for k in ("hid", "keyboard", "mouse", "kbdhid", "mouhid", "键盘", "鼠标"))


def is_keyboard(props: Dict[str, Any]) -> bool:
    p = _norm(props)
    svc = str(p.get("service", "")).lower()
    blob = " ".join(str(p.get(k, "")) for k in ("devicedesc", "class", "friendlyname", "product")).lower()
    if svc == "kbdhid":
        return True
    return "keyboard" in blob or "键盘" in blob


def device_allowed(dev_id: str, props: Dict[str, Any], allowed: Iterable[str] = ()) -> bool:
    """白名单：允许设备 ID 全等、或 VID/PID 子串（如 'VID_046D&PID_C52B'）命中。"""
    did = str(dev_id).upper()
    blob = " ".join([did] + [str(v).upper() for v in (props or {}).values()])
    for a in allowed or ():
        s = str(a).upper().strip()
        if not s:
            continue
        if s == did or s in blob:
            return True
    return False


def snapshot_usb() -> Dict[str, Dict[str, str]]:
    """设备快照：{device_id: {devicedesc, manufacturer, class, service, ...}}。"""
    if sys.platform == "win32":
        return _snapshot_win()
    if sys.platform.startswith("linux"):
        return _snapshot_linux()
    return {}


def _snapshot_win() -> Dict[str, Dict[str, str]]:
    if sys.platform != "win32":
        return {}
    try:
        import winreg  # noqa: PLC0415
    except Exception:  # noqa: BLE001
        return {}
    from security.win_compat import open_hklm  # noqa: PLC0415
    out: Dict[str, Dict[str, str]] = {}

    def walk(path: str, key_prefix: str) -> None:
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
                        for name in ("DeviceDesc", "Mfg", "Class", "Service",
                                     "FriendlyName", "ParentIdPrefix"):
                            try:
                                val, _ = winreg.QueryValueEx(ik, name)
                                props[name] = str(val)
                            except OSError:
                                pass
                        ik.Close()
                        dev_id = f"{key_prefix}{dev}\\{inst}"
                        if props:
                            out[dev_id] = props
                finally:
                    dk.Close()
        finally:
            k.Close()

    walk(r"SYSTEM\CurrentControlSet\Enum\USB", "USB\\")
    walk(r"SYSTEM\CurrentControlSet\Enum\USBSTOR", "USBSTOR\\")
    return out


def _snapshot_linux() -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    base = "/sys/bus/usb/devices"
    try:
        import os  # noqa: PLC0415
        for name in os.listdir(base):
            d = f"{base}/{name}"
            props: Dict[str, str] = {}
            for fld in ("idVendor", "idProduct", "product", "manufacturer", "bDeviceClass"):
                try:
                    with open(f"{d}/{fld}", "r", encoding="utf-8", errors="replace") as fh:
                        props[fld] = fh.read().strip()
                except OSError:
                    pass
            if props:
                out[f"usb:{name}"] = props
    except OSError:
        return {}
    return out


def detect_badusb(prev: Dict[str, Dict[str, str]], curr: Dict[str, Dict[str, str]],
                  allowed: Iterable[str] = ()) -> List[Dict[str, Any]]:
    """对比两次快照，返回近源 USB/HID 攻击线索（纯函数）。"""
    findings: List[Dict[str, Any]] = []
    prev = prev or {}
    curr = curr or {}

    new_ids = sorted(set(curr) - set(prev))
    for dev_id in new_ids:
        props = curr[dev_id]
        if device_allowed(dev_id, props, allowed):
            continue
        desc = str(props.get("DeviceDesc") or props.get("product") or "")
        base = {"device_id": dev_id, "desc": desc[:200],
                "class": str(props.get("Class") or props.get("bDeviceClass") or ""),
                "service": str(props.get("Service") or "")}
        if is_keyboard(props):
            findings.append({
                "kind": "badusb", "rule": "new_hid_keyboard", "severity": "HIGH",
                "detail": f"出现新的键盘/HID 设备（可能是 BadUSB）：{desc[:120]}",
                "evidence": {**base, "signal": "new_keyboard"},
            })
        elif is_hid(props):
            findings.append({
                "kind": "badusb", "rule": "new_hid_device", "severity": "MEDIUM",
                "detail": f"出现新的 HID 设备：{desc[:120]}",
                "evidence": {**base, "signal": "new_hid"},
            })
        else:
            findings.append({
                "kind": "badusb", "rule": "new_usb_device", "severity": "LOW",
                "detail": f"出现新的 USB 设备：{desc[:120]}",
                "evidence": {**base, "signal": "new_usb"},
            })

    # 形态切换：已有设备从非键盘变成键盘/HID（典型 BadUSB 伪装）
    for dev_id in sorted(set(prev) & set(curr)):
        if device_allowed(dev_id, curr[dev_id], allowed):
            continue
        was_kb, now_kb = is_keyboard(prev[dev_id]), is_keyboard(curr[dev_id])
        was_hid, now_hid = is_hid(prev[dev_id]), is_hid(curr[dev_id])
        if (not was_kb) and now_kb:
            findings.append({
                "kind": "badusb", "rule": "hid_class_switch", "severity": "HIGH",
                "detail": f"设备 {dev_id} 从非键盘切换为键盘/HID（BadUSB 典型行为）",
                "evidence": {"device_id": dev_id,
                             "before": prev[dev_id].get("Class") or prev[dev_id].get("DeviceDesc", ""),
                             "after": curr[dev_id].get("Class") or curr[dev_id].get("DeviceDesc", ""),
                             "signal": "class_switch"},
            })
        elif (not was_hid) and now_hid:
            findings.append({
                "kind": "badusb", "rule": "hid_class_switch", "severity": "MEDIUM",
                "detail": f"设备 {dev_id} 从非 HID 切换为 HID 设备",
                "evidence": {"device_id": dev_id, "signal": "class_switch_hid"},
            })
    return findings
