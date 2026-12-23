#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""memscan/external.py — 外部内存取证工具探测与调用（WinPmem / Volatility / AVML）。

系统只负责「探测 → 构造命令 → 执行（默认 dry-run）→ 校验产物」，不内置这些工具：
  - WinPmem  : 全内存镜像抓取（windows 驱动，需管理员）
  - Volatility: 镜像离线分析（插件如 windows.pslist / windows.malfind）
  - AVML     : Linux 内存抓取（/dev/crash 或 /proc/kcore）

找不到工具时如实返回 available=False，不做任何假装。
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]

__all__ = [
    "TOOL_CANDIDATES", "detect_memory_tools", "build_winpmem_command",
    "build_volatility_command", "is_admin", "capture_full_memory",
    "sha256_file",
]

# 候选文件名（按优先级）；实际路径通过 PATH 或 tools_dir / env 覆盖
TOOL_CANDIDATES: Dict[str, Dict[str, Any]] = {
    "winpmem": {"kind": "capture", "names": [
        "winpmem.exe", "winpmem_mini_x64_rc2.exe", "winpmem_mini_x64.exe",
        "winpmem_64.exe", "winpmem_mini_x86.exe",
    ]},
    "volatility": {"kind": "analysis", "names": ["vol.py", "vol.exe", "volatility3", "volatility"]},
    "avml": {"kind": "capture", "names": ["avml", "avml.exe"]},
}


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def is_admin() -> bool:
    if sys.platform != "win32":
        try:
            return os.geteuid() == 0  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            return False
    try:
        import ctypes  # noqa: PLC0415
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def _iter_dirs(extra_dirs: Iterable[str | Path] = ()) -> List[Path]:
    dirs: List[Path] = []
    env_dir = os.environ.get("MEMSCAN_TOOLS_DIR") or os.environ.get("BT_TOOLS_DIR")
    if env_dir:
        dirs.append(Path(env_dir))
    for d in extra_dirs or ():
        if d:
            dirs.append(Path(d))
    # 项目内常见位置 + PATH
    for rel in ("tools", "tools/memscan", "tools/bin", "tools/winpmem", "tools/volatility",
                "deployment/tools", "logs"):
        dirs.append(PROJECT_ROOT / rel)
    return dirs


def detect_memory_tools(extra_dirs: Iterable[str | Path] = (),
                        which_fn=None) -> Dict[str, Dict[str, Any]]:
    """探测外部内存取证工具。返回 {tool: {available, kind, path, source}}。"""
    which = which_fn or shutil.which
    dirs = _iter_dirs(extra_dirs)
    out: Dict[str, Dict[str, Any]] = {}
    for tool, meta in TOOL_CANDIDATES.items():
        found: Optional[Path] = None
        source = ""
        for name in meta["names"]:
            w = which(name)
            if w:
                found = Path(w)
                source = "PATH"
                break
        if found is None:
            for d in dirs:
                try:
                    if not d.is_dir():
                        continue
                except OSError:
                    continue
                for name in meta["names"]:
                    p = d / name
                    try:
                        if p.is_file():
                            found = p
                            source = str(d)
                            break
                    except OSError:
                        continue
                if found is not None:
                    break
        out[tool] = {
            "available": found is not None,
            "kind": meta["kind"],
            "path": str(found) if found else None,
            "source": source,
        }
    return out


def build_winpmem_command(exe: str | Path, out_path: str | Path) -> List[str]:
    """WinPmem 语法：winpmem.exe [options] <output>（默认抓写数据库全内存镜像）。"""
    return [str(exe), str(out_path)]


def build_volatility_command(exe: str | Path, image: str | Path,
                             plugin: str = "windows.pslist") -> List[str]:
    """Volatility3：vol.py -f <image> <plugin>；Volatility2（vol.py/vol.exe）：-f <image> --profile=... <plugin>。"""
    exe_s = str(exe)
    base = Path(exe_s).name.lower()
    if base == "vol.py" or base == "volatility":
        # 兼容 vol2：不强制 profile（用户可自行在 extra_args 传）
        return [exe_s, "-f", str(image), plugin]
    return [exe_s, "-f", str(image), plugin]


def capture_full_memory(out_path: str | Path, *, tool_path: Optional[str | Path] = None,
                        dry_run: bool = True, require_admin: bool = True,
                        timeout: int = 900,
                        extra_dirs: Iterable[str | Path] = ()) -> Dict[str, Any]:
    """抓取全内存镜像（需管理员 + WinPmem/AVML）。默认 dry_run 不落盘。"""
    out = Path(out_path)
    tool: Optional[str] = None
    info: Dict[str, Any] = {}
    if tool_path:
        tool = str(tool_path)
        info = {"available": Path(tool).is_file(), "kind": "capture", "path": tool, "source": "arg"}
    else:
        tools = detect_memory_tools(extra_dirs)
        for name in ("winpmem", "avml"):
            if tools.get(name, {}).get("available"):
                info = tools[name]
                tool = info["path"]
                info["tool"] = name
                break
    result: Dict[str, Any] = {
        "ok": False, "dry_run": bool(dry_run), "tool": info.get("tool") or (
            Path(tool).name if tool else None), "path": str(out),
        "command": None, "sha256": None, "size": None, "admin": is_admin(), "error": None,
    }
    if not tool:
        result["error"] = "未找到可用的全内存抓取工具（WinPmem/AVML）。请把可执行文件放到 tools/ 或设置 MEMSCAN_TOOLS_DIR。"
        return result
    if not info.get("available"):
        result["error"] = f"指定的工具路径不存在：{tool}"
        return result
    from security.win_compat import os_info  # noqa: PLC0415
    oi = os_info()
    result["os"] = oi.friendly_name
    if "winpmem" in Path(tool).name.lower() and oi.is_windows and \
            oi.arch not in ("AMD64", "x86_64"):
        result["error"] = (f"WinPmem 仅支持 x64 Windows（Win10/Win11 x64），"
                           f"当前架构 {oi.arch}")
        return result
    if str(info.get("tool") or "").lower() == "avml" or Path(tool).name.lower().startswith("avml"):
        cmd = [tool, str(out), "--source", "/dev/crash"]
    else:
        cmd = build_winpmem_command(tool, out)
    result["command"] = cmd
    if require_admin and not result["admin"]:
        result["error"] = "需要管理员/root 权限才能抓取全内存镜像"
        return result
    if dry_run:
        result["ok"] = True
        return result
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
        if proc.returncode != 0:
            result["error"] = f"工具退出码 {proc.returncode}: {proc.stderr.decode('utf-8', 'replace')[:300]}"
            return result
        if not out.is_file():
            result["error"] = "工具已退出但未生成镜像文件"
            return result
        result["size"] = out.stat().st_size
        result["sha256"] = sha256_file(out)
        result["ok"] = True
    except (OSError, subprocess.SubprocessError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result
