#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""memscan/runner.py — 内存扫描统一入口（CLI / 调度器 / Agent 共用）。"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]

from memscan.external import capture_full_memory, detect_memory_tools  # noqa: E402
from memscan.winmem import load_rules, scan_system  # noqa: E402

__all__ = ["load_memscan_config", "run_memscan", "make_run_once", "save_state"]

DEFAULT_CONFIG_PATH = PROJECT_ROOT / "memscan" / "config.yaml"


def load_memscan_config(path: Optional[Path] = None) -> Dict[str, Any]:
    p = Path(path) if path else DEFAULT_CONFIG_PATH
    if not p.exists():
        return {}
    try:
        import yaml  # noqa: PLC0415
        return yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001
        return {}


def _abs(path: str) -> Path:
    p = Path(path)
    return p if p.is_absolute() else (PROJECT_ROOT / p)


def save_state(state_path: str, payload: Dict[str, Any]) -> None:
    p = _abs(state_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def run_memscan(cfg: Optional[Dict[str, Any]] = None, *,
                do_external: Optional[bool] = None,
                pids: Optional[list] = None) -> Dict[str, Any]:
    """跑一次内存扫描（可附带外部全内存镜像），写状态摘要并返回结果。"""
    cfg = cfg if cfg is not None else load_memscan_config()
    scan_cfg = cfg.get("scan") or {}
    ext_cfg = cfg.get("external") or {}
    rules_path = _abs(str(cfg.get("rules_path") or "memscan/rules.yaml"))
    rules = load_rules(rules_path)
    t0 = time.time()
    res = scan_system(
        rules, pids=pids,
        exclude_pids=scan_cfg.get("exclude_pids") or [],
        max_region_bytes=int(scan_cfg.get("max_region_mb") or 64) * 1024 * 1024,
        max_total_bytes=int(scan_cfg.get("max_total_mb") or 256) * 1024 * 1024,
        detect_rwx=bool(scan_cfg.get("detect_rwx", False)),
        include_images=bool(scan_cfg.get("include_images", False)),
        heuristics=bool(scan_cfg.get("heuristics", True)),
    )
    out: Dict[str, Any] = {
        "ok": True, "scanned_at": t0, "elapsed_seconds": round(time.time() - t0, 2),
        "rules": len(rules), **res,
    }
    if do_external is None:
        do_external = False
    if do_external and bool(ext_cfg.get("enabled", True)):
        cap_dir = _abs(str(ext_cfg.get("capture_dir") or "logs/memscan"))
        name = f"memdump_{time.strftime('%Y%m%d_%H%M%S')}.raw"
        out["external_capture"] = capture_full_memory(
            cap_dir / name,
            dry_run=bool(ext_cfg.get("dry_run", True)),
            require_admin=bool(ext_cfg.get("require_admin", True)),
            extra_dirs=ext_cfg.get("tools_dir") or [],
        )
    state_path = str(cfg.get("state_path") or "logs/memscan/last_scan.json")
    try:
        save_state(state_path, {"scanned_at": out["scanned_at"], "count": out["count"],
                                "findings": out["findings"][:200],
                                "scanned_processes": out["scanned_processes"],
                                "scanned_bytes": out["scanned_bytes"]})
    except OSError:
        pass
    return out


def make_run_once(cfg: Optional[Dict[str, Any]] = None):
    cfg2 = cfg if cfg is not None else load_memscan_config()

    def _run(do_external: bool) -> Dict[str, Any]:
        return run_memscan(cfg2, do_external=do_external)

    return _run
