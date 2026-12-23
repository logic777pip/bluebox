#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lowlevel/scanner.py — 系统-1 层扫描编排 + 基线持久化。

首次运行：**只建基线**（记录当前 USB/PCI/引导哈希），只报安全姿势类问题
（Secure Boot 关闭、内核 DMA 保护关闭、测试签名启动项）——不把已有设备当新设备报，
否则第一次跑就是几十条误报。

随后每次：与基线比较，产出设备新增/类别切换/引导文件变化发现。
基线文件 `logs/lowlevel/baseline.json`。
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
import sys  # noqa: E402
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from lowlevel.dma import detect_dma, kernel_dma_protection_status, snapshot_pci  # noqa: E402
from lowlevel.firmware import (  # noqa: E402
    boot_artifact_hashes,
    boot_flags,
    detect_firmware,
    hvci_status,
    secure_boot_status,
)
from lowlevel.usb import detect_badusb, snapshot_usb  # noqa: E402
from security.win_compat import capabilities, os_info  # noqa: E402

__all__ = ["LowLevelConfig", "LowLevelScanner", "run_scan", "DEFAULT_STATE_PATH"]

DEFAULT_STATE_PATH = PROJECT_ROOT / "logs" / "lowlevel" / "baseline.json"


@dataclass
class LowLevelConfig:
    enabled: bool = True
    state_path: str = "logs/lowlevel/baseline.json"
    report_posture: bool = True
    allowed_usb: List[str] = field(default_factory=list)
    allowed_pci: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "LowLevelConfig":
        raw = raw or {}
        return cls(
            enabled=bool(raw.get("enabled", True)),
            state_path=str(raw.get("state_path") or "logs/lowlevel/baseline.json"),
            report_posture=bool(raw.get("report_posture", True)),
            allowed_usb=[str(x) for x in (raw.get("allowed_usb") or [])],
            allowed_pci=[str(x) for x in (raw.get("allowed_pci") or [])],
        )

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "LowLevelConfig":
        p = Path(path) if path else (PROJECT_ROOT / "lowlevel" / "config.yaml")
        if not p.exists():
            return cls()
        try:
            import yaml  # noqa: PLC0415
            return cls.from_dict(yaml.safe_load(p.read_text(encoding="utf-8")) or {})
        except Exception:  # noqa: BLE001
            return cls()


class LowLevelScanner:
    def __init__(self, config: Optional[LowLevelConfig] = None, *,
                 state_path: Optional[Path] = None) -> None:
        self.cfg = config or LowLevelConfig()
        p = Path(state_path) if state_path else Path(self.cfg.state_path)
        self.state_path = p if p.is_absolute() else (PROJECT_ROOT / p)

    # -- 基线 -- #
    def load_baseline(self) -> Optional[Dict[str, Any]]:
        try:
            if self.state_path.exists():
                data = json.loads(self.state_path.read_text(encoding="utf-8"))
                return data if isinstance(data, dict) else None
        except (OSError, json.JSONDecodeError):
            return None
        return None

    def save_baseline(self, baseline: Dict[str, Any]) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(json.dumps(baseline, ensure_ascii=False, indent=2),
                                   encoding="utf-8")

    # -- 扫描 -- #
    def scan(self) -> Dict[str, Any]:
        if not self.cfg.enabled:
            return {"enabled": False, "findings": [], "count": 0}
        prev = self.load_baseline()
        first_run = prev is None
        info = os_info()
        caps = capabilities(info)

        usb = snapshot_usb()
        pci = snapshot_pci()
        posture = secure_boot_status()
        dma_status = (kernel_dma_protection_status().get("status", "unknown")
                      if caps.get("lowlevel_dma_posture") else "unknown")
        hvci = hvci_status() if caps.get("lowlevel_hvci") else "unknown"
        flags = boot_flags()
        hashes = boot_artifact_hashes()

        findings: List[Dict[str, Any]] = []
        # 安全姿势类（首轮也报）；仅 Windows 才有的姿势，其他平台自动为空
        findings += detect_firmware(posture, flags, None, hashes,
                                    report_posture=self.cfg.report_posture)
        if first_run:
            # 首轮只报 DMA 保护姿势，不报设备变更
            findings += [f for f in detect_dma({}, {}, dma_status, self.cfg.allowed_pci)
                         if f.get("rule") == "kernel_dma_protection_disabled"]
        else:
            findings += detect_badusb(prev.get("usb") or {}, usb, self.cfg.allowed_usb)
            findings += detect_dma(prev.get("pci") or {}, pci, dma_status,
                                   self.cfg.allowed_pci)
            findings += detect_firmware(posture, flags, prev.get("boot_hashes") or {},
                                        hashes, report_posture=False)

        for f in findings:
            f.setdefault("os", info.friendly_name)
            f.setdefault("os_family", info.family)

        self.save_baseline({
            "saved_at": time.time(), "usb": usb, "pci": pci, "boot_hashes": hashes,
            "posture": {"secure_boot": posture, "dma": dma_status, "hvci": hvci,
                        "os": info.friendly_name, "os_build": info.build},
        })
        return {
            "enabled": True,
            "first_run": first_run,
            "scanned_at": time.time(),
            "findings": findings,
            "count": len(findings),
            "os": {"friendly_name": info.friendly_name, "family": info.family,
                   "build": info.build, "is_win10": info.is_win10, "is_win11": info.is_win11,
                   "supported": info.supported},
            "posture": {"secure_boot": posture, "dma_protection": dma_status, "hvci": hvci,
                        "usb_devices": len(usb), "pci_devices": len(pci),
                        "boot_hashes": len(hashes)},
        }


def run_scan(config_path: Optional[Path] = None, *,
             state_path: Optional[Path] = None) -> Dict[str, Any]:
    cfg = LowLevelConfig.load(config_path) if config_path else LowLevelConfig.load()
    return LowLevelScanner(cfg, state_path=state_path).scan()
