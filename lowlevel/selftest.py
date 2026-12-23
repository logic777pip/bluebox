#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lowlevel/selftest.py — 系统-1 层检测自检（纯函数 + 注入快照，离线确定性）。"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

import lowlevel.scanner as scanner_mod
from lowlevel.dma import detect_dma
from lowlevel.firmware import detect_firmware
from lowlevel.scanner import LowLevelConfig, LowLevelScanner
from lowlevel.usb import detect_badusb

__all__ = ["run_selftest"]


def _kb(desc: str = "HID Keyboard Device", service: str = "kbdhid") -> Dict[str, str]:
    return {"DeviceDesc": desc, "Class": "Keyboard", "Service": service}


def _storage(desc: str = "USB Mass Storage Device") -> Dict[str, str]:
    return {"DeviceDesc": desc, "Class": "USB", "Service": "USBSTOR"}


def run_selftest() -> Dict[str, Any]:
    checks: List[Tuple[str, bool, str]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))

    # ---------------- BadUSB ---------------- #
    prev = {"USB\\VID_046D&PID_C52B\\1": _storage()}
    curr = dict(prev)
    curr["USB\\VID_DEAD&PID_BEEF\\2"] = _kb()
    f = detect_badusb(prev, curr)
    kb = [x for x in f if x["rule"] == "new_hid_keyboard"]
    add("badusb: 新键盘设备 → HIGH", bool(kb) and kb[0]["severity"] == "HIGH", str(f))
    add("badusb: 白名单设备不报",
        detect_badusb(prev, curr, allowed=["VID_DEAD&PID_BEEF"]) == [])

    curr2 = dict(prev)
    curr2["USB\\VID_1111&PID_2222\\3"] = _storage()
    f2 = detect_badusb(prev, curr2)
    add("badusb: 新存储设备 → LOW",
        bool(f2) and f2[0]["rule"] == "new_usb_device" and f2[0]["severity"] == "LOW", str(f2))

    # 形态切换：同一设备从存储变成键盘
    prev3 = {"USB\\VID_AAAA&PID_BBBB\\1": _storage()}
    curr3 = {"USB\\VID_AAAA&PID_BBBB\\1": _kb()}
    f3 = detect_badusb(prev3, curr3)
    add("badusb: 设备类别切换（存储→键盘）→ HIGH",
        any(x["rule"] == "hid_class_switch" and x["severity"] == "HIGH" for x in f3), str(f3))

    # ---------------- DMA ---------------- #
    pci_prev = {"PCI\\VEN_8086&DEV_1234\\1": {"DeviceDesc": "Intel SATA Controller"}}
    pci_curr = dict(pci_prev)
    pci_curr["PCI\\VEN_DEAD&DEV_BEEF\\2"] = {"DeviceDesc": "Thunderbolt(TM) Controller"}
    fd = detect_dma(pci_prev, pci_curr, dma_status="disabled")
    add("dma: 新雷雳设备 → HIGH",
        any(x["rule"] == "new_thunderbolt_device" and x["severity"] == "HIGH" for x in fd),
        str(fd))
    add("dma: 内核 DMA 保护关闭 → MEDIUM 姿势告警",
        any(x["rule"] == "kernel_dma_protection_disabled" and x["severity"] == "MEDIUM"
            for x in fd))
    add("dma: 白名单设备不报",
        detect_dma(pci_prev, pci_curr, dma_status="enabled", allowed=["VEN_DEAD&DEV_BEEF"]) == [])

    # ---------------- 固件 / 引导 ---------------- #
    fw = detect_firmware("disabled", [], None, {}, report_posture=True)
    add("firmware: Secure Boot 关闭 → HIGH",
        any(x["rule"] == "secure_boot_disabled" and x["severity"] == "HIGH" for x in fw), str(fw))
    fw2 = detect_firmware("enabled", ["TESTSIGNING"], None, {})
    add("firmware: 测试签名启动项 → MEDIUM",
        any(x["rule"] == "boot_test_flags" and x["severity"] == "MEDIUM" for x in fw2), str(fw2))
    fw3 = detect_firmware("enabled", [], {"ntoskrnl": "aaa"}, {"ntoskrnl": "bbb"})
    add("firmware: 引导文件哈希变化 → HIGH",
        any(x["rule"] == "boot_file_modified" and x["severity"] == "HIGH" for x in fw3), str(fw3))
    fw4 = detect_firmware("enabled", [], {"ntoskrnl": "aaa"}, {"ntoskrnl": "aaa"})
    add("firmware: 无变化 → 无发现", fw4 == [], str(fw4))

    # ---------------- 扫描器（注入快照） ---------------- #
    tmp = Path(tempfile.mkdtemp(prefix="bt-lowlevel-"))
    orig = (scanner_mod.snapshot_usb, scanner_mod.snapshot_pci,
            scanner_mod.secure_boot_status, scanner_mod.kernel_dma_protection_status,
            scanner_mod.boot_flags, scanner_mod.boot_artifact_hashes)
    usb_state = {"USB\\VID_046D&PID_C52B\\1": _storage()}
    pci_state = {"PCI\\VEN_8086&DEV_1234\\1": {"DeviceDesc": "Intel SATA"}}
    try:
        scanner_mod.snapshot_usb = lambda: dict(usb_state)
        scanner_mod.snapshot_pci = lambda: dict(pci_state)
        scanner_mod.secure_boot_status = lambda: "enabled"
        scanner_mod.kernel_dma_protection_status = lambda: {"status": "enabled"}
        scanner_mod.boot_flags = lambda: []
        scanner_mod.boot_artifact_hashes = lambda: {"ntoskrnl": "aaa"}

        sc = LowLevelScanner(LowLevelConfig(state_path=str(tmp / "baseline.json")))
        r1 = sc.scan()
        add("scan: 首次运行只建基线（不报设备变更）",
            r1["first_run"] is True and r1["count"] == 0, str(r1["findings"]))
        add("scan: 基线文件写入", (tmp / "baseline.json").exists())

        # 第二次：插入新键盘
        usb_state["USB\\VID_DEAD&PID_BEEF\\9"] = _kb()
        r2 = sc.scan()
        add("scan: 第二次运行检出 BadUSB",
            r2["first_run"] is False and any(x["rule"] == "new_hid_keyboard" for x in r2["findings"]),
            str(r2["findings"]))

        # 持久化：新实例读取基线后仍只报增量
        sc2 = LowLevelScanner(LowLevelConfig(state_path=str(tmp / "baseline.json")))
        r3 = sc2.scan()
        add("scan: 基线跨实例持久化（无新增 → 无发现）",
            r3["first_run"] is False and r3["count"] == 0, str(r3["findings"]))
    finally:
        (scanner_mod.snapshot_usb, scanner_mod.snapshot_pci,
         scanner_mod.secure_boot_status, scanner_mod.kernel_dma_protection_status,
         scanner_mod.boot_flags, scanner_mod.boot_artifact_hashes) = orig

    passed = sum(1 for _, ok, _ in checks if ok)
    failed = len(checks) - passed
    return {"passed": passed, "failed": failed, "total": len(checks),
            "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks]}
