#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lowlevel — 「系统-1」层检测：BadUSB（HID 注入）、DMA（雷雳/PCIe 直读内存）、UEFI/固件与引导链。

这些攻击位于操作系统之下（近源/物理层），常规 EDR/日志检测看不到，因此单独成层：

  lowlevel.usb       USB/HID 设备基线 + 变更检测（新键盘/HID、设备类别切换）
  lowlevel.dma       PCI/Thunderbolt 设备基线 + 内核 DMA 保护状态
  lowlevel.firmware  Secure Boot、测试签名/完整性校验开关、引导文件哈希基线
  lowlevel.scanner   聚合 + 基线持久化（首次运行只建基线，不报设备变更，避免误报）

自检：python -m lowlevel.cli selftest
"""

from __future__ import annotations

from .dma import detect_dma, kernel_dma_protection_status, snapshot_pci  # noqa: F401
from .firmware import (  # noqa: F401
    boot_artifact_hashes,
    boot_flags,
    detect_firmware,
    hvci_status,
    secure_boot_status,
)
from .scanner import LowLevelScanner, run_scan  # noqa: F401
from .usb import detect_badusb, snapshot_usb  # noqa: F401

__all__ = [
    "snapshot_usb", "detect_badusb",
    "snapshot_pci", "kernel_dma_protection_status", "detect_dma",
    "secure_boot_status", "boot_flags", "boot_artifact_hashes", "detect_firmware",
    "hvci_status", "LowLevelScanner", "run_scan",
]
