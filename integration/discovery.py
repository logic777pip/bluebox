#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""integration/discovery.py — 自动发现本机**已安装的安全工具**。

做什么
------
按 `integration/catalog.py` 的目录，逐个工具做三类探测并汇总成清单：

  1. `PATH` 查找（可执行文件名）
  2. 常见安装路径（支持 `%SystemRoot%` 这类环境变量展开）
  3. 运行中进程 / 服务名（例如 `suricata`、`MsMpEng`）

输出 `logs/security_tools_inventory.json`，供：
  * `integration/bindings.py` 自动生成命令行适配器（netsh / iptables / taskkill / tshark …）
  * `actions/adapters` 的 `discovered` 适配器读取
  * `mesh` 节点把「本机能做什么」上报给协调器（能力通告）

安全约束
--------
* 探测**只读**：只做 `which` / 路径存在性检查 / 进程名匹配；
  版本探测（`--version`）默认关闭，开启时带超时。
* 探测**不执行任何处置动作**，也不修改系统状态。
* 结果里不包含任何凭据。
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from integration.catalog import TOOL_CATALOG, ToolSpec, tools_for_platform  # noqa: E402

__all__ = [
    "DetectedTool",
    "detect_tools",
    "running_processes",
    "build_inventory",
    "discover_inventory",
    "save_inventory",
    "load_inventory",
    "inventory_summary",
    "INVENTORY_PATH",
]

INVENTORY_PATH = PROJECT_ROOT / "logs" / "security_tools_inventory.json"


@dataclass
class DetectedTool:
    key: str
    name: str
    kind: str
    vendor: str
    platform: str
    executable: str = ""
    version: str = ""
    running: bool = False
    evidence: List[str] = field(default_factory=list)
    bindable_actions: List[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- #
#  基础探测
# --------------------------------------------------------------------------- #

def running_processes() -> List[str]:
    """返回运行中进程名（小写，去掉 .exe）。psutil 不可用时返回空列表。"""
    names: List[str] = []
    try:
        import psutil  # noqa: PLC0415
        for p in psutil.process_iter(["name"]):
            n = (p.info.get("name") or "").strip().lower()
            if n.endswith(".exe"):
                n = n[:-4]
            if n:
                names.append(n)
    except Exception:  # noqa: BLE001 — 探测失败不能拖垮调用方
        return []
    return sorted(set(names))


def _expand(path: str, env: Dict[str, str]) -> str:
    """展开 `%VAR%`（Windows）与 `$VAR` / `${VAR}`（POSIX）形式的环境变量。"""
    out = path
    for k, v in env.items():
        out = out.replace(f"%{k}%", v).replace(f"${{{k}}}", v).replace(f"${k}", v)
    return out


def _probe_version(exe: str, version_args: Sequence[str], timeout: float) -> str:
    if not version_args:
        return ""
    try:
        proc = subprocess.run(  # noqa: S603 — argv 列表，shell=False，且只来自目录常量
            [exe, *version_args],
            capture_output=True, text=True, timeout=timeout,
            shell=False, encoding="utf-8", errors="replace",
        )
    except Exception:  # noqa: BLE001
        return ""
    text = (proc.stdout or proc.stderr or "").strip()
    return text.splitlines()[0][:120] if text else ""


# --------------------------------------------------------------------------- #
#  主探测
# --------------------------------------------------------------------------- #

def detect_tools(
    *,
    platform_name: Optional[str] = None,
    which: Optional[Callable[[str], Optional[str]]] = None,
    path_exists: Optional[Callable[[str], bool]] = None,
    processes: Optional[Iterable[str]] = None,
    env: Optional[Dict[str, str]] = None,
    with_version: bool = False,
    version_timeout: float = 2.0,
    catalog: Optional[Dict[str, ToolSpec]] = None,
) -> List[DetectedTool]:
    """探测本机已安装的安全工具。

    所有外部依赖都可注入（`which`/`path_exists`/`processes`/`env`），
    因此自检可以完全离线、确定性地跑。
    """
    platform_name = platform_name or sys.platform
    which = which or shutil.which
    path_exists = path_exists or os.path.exists
    env_map = dict(env if env is not None else os.environ)
    proc_set = {str(p).lower().removesuffix(".exe") for p in (processes if processes is not None
                                                              else running_processes())}
    cat = catalog or TOOL_CATALOG

    specs = [t for t in cat.values() if platform_name in t.platforms]
    found: List[DetectedTool] = []

    for spec in specs:
        exe = ""
        evidence: List[str] = []
        for probe in spec.probes:
            hit = which(probe)
            if hit:
                exe = hit
                evidence.append(f"PATH:{probe} -> {hit}")
                break
        if not exe:
            for raw in spec.paths:
                expanded = _expand(raw, env_map)
                if "%" in expanded or "$" in expanded:  # 变量没展开成功
                    continue
                if path_exists(expanded):
                    exe = expanded
                    evidence.append(f"PATH_EXISTS:{expanded}")
                    break
        running = False
        for pname in spec.processes:
            if pname.lower().removesuffix(".exe") in proc_set:
                running = True
                evidence.append(f"PROCESS:{pname}")
                break
        if not exe and not running:
            continue

        version = _probe_version(exe, spec.version_args, version_timeout) if (with_version and exe) else ""
        found.append(DetectedTool(
            key=spec.key, name=spec.name, kind=spec.kind, vendor=spec.vendor,
            platform=platform_name, executable=exe, version=version, running=running,
            evidence=evidence, bindable_actions=list(spec.bindable_actions), notes=spec.notes,
        ))

    found.sort(key=lambda d: (d.kind, d.key))
    return found


# --------------------------------------------------------------------------- #
#  清单读写
# --------------------------------------------------------------------------- #

def build_inventory(detected: Sequence[DetectedTool], *,
                    platform_name: Optional[str] = None) -> Dict[str, Any]:
    platform_name = platform_name or sys.platform
    bindable: Dict[str, List[str]] = {}
    for d in detected:
        for act in d.bindable_actions:
            bindable.setdefault(act, []).append(d.key)
    kinds: Dict[str, int] = {}
    for d in detected:
        kinds[d.kind] = kinds.get(d.kind, 0) + 1
    return {
        "version": 1,
        "platform": platform_name,
        "host": socket.gethostname(),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tools": [d.to_dict() for d in detected],
        "count": len(detected),
        "kinds": kinds,
        "bindable_actions": {k: sorted(v) for k, v in sorted(bindable.items())},
    }


def discover_inventory(path: Optional[Path] = None, *, with_version: bool = False,
                       save: bool = True) -> Dict[str, Any]:
    """一次完整发现；默认写入 `logs/security_tools_inventory.json`。"""
    detected = detect_tools(with_version=with_version)
    inv = build_inventory(detected)
    if save:
        save_inventory(inv, path or INVENTORY_PATH)
    return inv


def save_inventory(inventory: Dict[str, Any], path: Optional[Path] = None) -> Path:
    target = Path(path or INVENTORY_PATH)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(inventory, ensure_ascii=False, indent=2), encoding="utf-8")
    return target


def load_inventory(path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    target = Path(path or INVENTORY_PATH)
    if not target.exists():
        return None
    try:
        return json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def inventory_summary(inventory: Dict[str, Any]) -> str:
    tools = inventory.get("tools") or []
    if not tools:
        return f"未发现已知安全工具（platform={inventory.get('platform')}）"
    lines = [f"发现 {len(tools)} 个安全工具（platform={inventory.get('platform')}）"]
    for t in tools:
        flags = []
        if t.get("running"):
            flags.append("运行中")
        if t.get("bindable_actions"):
            flags.append("可绑定:" + ",".join(t["bindable_actions"]))
        if t.get("executable"):
            flags.append(t["executable"])
        lines.append(f"  - [{t.get('kind','?')}] {t.get('name')}（{t.get('key')}）"
                     + ("  " + " | ".join(flags) if flags else ""))
    ba = inventory.get("bindable_actions") or {}
    if ba:
        lines.append("可自动绑定的 PDCERF 动作：" +
                     "；".join(f"{a}←{','.join(ts)}" for a, ts in ba.items()))
    return "\n".join(lines)
