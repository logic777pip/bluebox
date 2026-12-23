#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incident/backup.py — 被攻击系统备份 / 恢复（Windows 10/11 与 Linux）。

三种策略（可插拔，按需切换）：
  * vss     : Windows 卷影复制（Win32_ShadowCopy.Create）+ robocopy 从卷影快照拷出关键目录。
              Win10 与 Win11 都自带 PowerShell 5.1 / CIM / robocopy；需管理员。默认 dry-run。
  * copy    : 纯 Python 目录复制（shutil），跨平台，不带快照（文件可能被占用/被改写到一半）。
  * command : 用户自定义外部备份命令模板（argv 列表，支持 {src} {dst} {case_id}）。

平台差异（Win10/Win11）：
  * 全部走 `security.win_compat.ps_encoded_command`（-EncodedCommand UTF-16LE），规避
    引号/编码问题；不依赖 wmic（Win11 24H2 已移除）。
  * 非 Windows 上 vss 策略如实报不可用（不假装成功）。

恢复是两阶段：`restore_plan()` 只生成脚本；`restore(confirm=True)` 才会真的写回。
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from security.win_compat import (  # noqa: E402
    capabilities,
    os_info,
    ps_encoded_command,
    run_powershell,
    tool_path,
)

__all__ = ["BackupConfig", "BackupRecord", "BackupManager", "default_targets"]

_PS_SHADOW_CREATE = r"""
$ErrorActionPreference = 'Stop'
$args2 = @{ Volume = '__VOLUME__'; Context = 'ClientAccessible' }
$r = Get-CimInstance -ClassName Win32_ShadowCopy -List | Invoke-CimMethod -MethodName Create -Arguments $args2
if ($null -eq $r -or $r.ReturnValue -ne 0) { Write-Output ("SHADOW_FAIL=" + $r.ReturnValue); exit 3 }
$sc = Get-CimInstance -ClassName Win32_ShadowCopy | Where-Object { $_.ID -eq $r.ShadowID } | Select-Object -First 1
if ($null -eq $sc) { Write-Output 'SHADOW_FAIL=lookup'; exit 4 }
Write-Output ("SHADOW_ID=" + $r.ShadowID)
Write-Output ("SHADOW_DEVICE=" + $sc.DeviceObject)
"""
_PS_SHADOW_DELETE = r"""
$ErrorActionPreference = 'Continue'
Get-CimInstance -ClassName Win32_ShadowCopy |
    Where-Object { $_.ID -eq '__SHADOW_ID__' } |
    ForEach-Object { $_ | Invoke-CimMethod -MethodName Delete | Out-Null }
Write-Output 'SHADOW_DELETED'
"""


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def default_targets() -> List[str]:
    """默认备份目标：持久化/自启动/凭证相关的小目录（体积可控，且对 IR 最有价值）。"""
    if sys.platform == "win32":
        root = os.environ.get("SystemRoot") or r"C:\Windows"
        prof = os.environ.get("USERPROFILE") or r"C:\Users\Default"
        appdata = os.environ.get("APPDATA") or os.path.join(prof, "AppData", "Roaming")
        programdata = os.environ.get("ProgramData") or r"C:\ProgramData"
        return [
            os.path.join(root, "System32", "drivers", "etc"),
            os.path.join(root, "System32", "Tasks"),
            os.path.join(programdata, "Microsoft", "Windows", "Start Menu", "Programs", "StartUp"),
            os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
            os.path.join(prof, "Desktop"),
            os.path.join(prof, "Documents"),
        ]
    return ["/etc/hosts", "/etc/crontab", "/etc/cron.d"]


@dataclass
class BackupConfig:
    enabled: bool = True
    strategy: str = "vss"                      # vss | copy | command
    dry_run: bool = True
    destination: str = "logs/backups"
    targets: List[str] = field(default_factory=list)          # 空 → default_targets()
    keep_shadow: bool = False
    command_template: List[str] = field(default_factory=list)
    max_bytes: int = 2 * 1024 * 1024 * 1024

    @classmethod
    def from_dict(cls, raw: Optional[Dict[str, Any]]) -> "BackupConfig":
        raw = raw or {}
        return cls(
            enabled=bool(raw.get("enabled", True)),
            strategy=str(raw.get("strategy") or "vss").lower(),
            dry_run=bool(raw.get("dry_run", True)),
            destination=str(raw.get("destination") or "logs/backups"),
            targets=[str(x) for x in (raw.get("targets") or [])],
            keep_shadow=bool(raw.get("keep_shadow", False)),
            command_template=[str(x) for x in (raw.get("command_template") or [])],
            max_bytes=int(raw.get("max_bytes") or 2 * 1024 * 1024 * 1024),
        )


@dataclass
class BackupRecord:
    case_id: str
    strategy: str
    dry_run: bool
    ok: bool
    started_at: str
    finished_at: str = ""
    targets: List[str] = field(default_factory=list)
    destination: str = ""
    copied_files: int = 0
    copied_bytes: int = 0
    truncated: bool = False
    shadow_id: str = ""
    shadow_device: str = ""
    commands: List[str] = field(default_factory=list)
    pairs: List[Dict[str, str]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    manifest_path: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class BackupManager:
    def __init__(self, cfg: Optional[BackupConfig] = None, *,
                 root: Optional[Path] = None) -> None:
        self.cfg = cfg or BackupConfig()
        self.root = Path(root) if root else PROJECT_ROOT
        dest = Path(self.cfg.destination)
        self.dest_root = dest if dest.is_absolute() else (self.root / dest)
        self.info = os_info()
        self.caps = capabilities(self.info)

    # ------------------------------------------------------------------ #
    def _safe_label(self, target: str) -> str:
        raw = str(target).replace(":", "").replace("\\", "_").replace("/", "_")
        raw = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in raw)
        return (raw or "target")[:80]

    def _volume_of(self, target: str) -> str:
        drive, _ = os.path.splitdrive(str(target))
        return (drive + "\\") if drive else "C:\\"

    def create(self, case_id: str, targets: Optional[List[str]] = None,
               dry_run: Optional[bool] = None) -> BackupRecord:
        targets = list(targets if targets is not None
                       else (self.cfg.targets or default_targets()))
        dry = self.cfg.dry_run if dry_run is None else bool(dry_run)
        rec = BackupRecord(case_id=case_id, strategy=self.cfg.strategy, dry_run=dry, ok=False,
                           started_at=_now_iso(), targets=targets)
        case_dir = self.dest_root / case_id
        case_dir.mkdir(parents=True, exist_ok=True)
        rec.destination = str(case_dir)

        if not self.cfg.enabled:
            rec.errors.append("backup disabled by config")
            return self._finish(rec, case_dir)
        try:
            if self.cfg.strategy == "copy":
                self._do_copy(rec, case_dir, dry)
            elif self.cfg.strategy == "command":
                self._do_command(rec, case_dir, dry)
            else:
                self._do_vss(rec, case_dir, dry)
        except Exception as exc:  # noqa: BLE001
            rec.errors.append(f"{type(exc).__name__}: {exc}")
        rec.ok = not rec.errors and (rec.dry_run or rec.copied_files > 0 or bool(rec.commands))
        return self._finish(rec, case_dir)

    def _finish(self, rec: BackupRecord, case_dir: Path) -> BackupRecord:
        rec.finished_at = _now_iso()
        mp = case_dir / "backup_manifest.json"
        rec.manifest_path = str(mp)
        try:
            mp.write_text(json.dumps(rec.to_dict(), ensure_ascii=False, indent=2),
                          encoding="utf-8")
        except OSError as exc:
            rec.errors.append(f"manifest write: {exc}")
        return rec

    # ---------------- copy 策略 ---------------- #
    def _do_copy(self, rec: BackupRecord, case_dir: Path, dry: bool) -> None:
        budget = self.cfg.max_bytes
        for t in rec.targets:
            src = Path(t)
            dst = case_dir / self._safe_label(t)
            rec.pairs.append({"target": str(src), "stored": dst.name})
            if dry:
                rec.commands.append(f"copy {src} -> {dst}")
                continue
            if not src.exists():
                rec.errors.append(f"target missing: {src}")
                continue
            if src.is_file():
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                rec.copied_files += 1
                rec.copied_bytes += src.stat().st_size
                continue
            for root, _dirs, files in os.walk(src):
                rel = Path(root).relative_to(src)
                (dst / rel).mkdir(parents=True, exist_ok=True)
                for fn in files:
                    sp = Path(root) / fn
                    try:
                        size = sp.stat().st_size
                    except OSError:
                        continue
                    if rec.copied_bytes + size > budget:
                        rec.truncated = True
                        continue
                    try:
                        shutil.copy2(sp, dst / rel / fn)
                        rec.copied_files += 1
                        rec.copied_bytes += size
                    except OSError as exc:
                        rec.errors.append(f"copy {sp}: {exc}")

    # ---------------- command 策略 ---------------- #
    def _do_command(self, rec: BackupRecord, case_dir: Path, dry: bool) -> None:
        tmpl = self.cfg.command_template
        if not tmpl:
            rec.errors.append("command strategy needs backup.command_template")
            return
        for t in rec.targets:
            src = Path(t)
            dst = case_dir / self._safe_label(t)
            argv = [a.replace("{src}", str(src)).replace("{dst}", str(dst))
                    .replace("{case_id}", rec.case_id) for a in tmpl]
            rec.commands.append(" ".join(argv))
            rec.pairs.append({"target": str(src), "stored": dst.name})
            if dry:
                continue
            try:
                proc = subprocess.run(argv, capture_output=True, timeout=600, check=False)
                if proc.returncode != 0:
                    rec.errors.append(f"command exit {proc.returncode}: {argv[0]}")
                else:
                    rec.copied_files += 1
            except (OSError, subprocess.SubprocessError) as exc:
                rec.errors.append(f"command {argv[0]}: {exc}")

    # ---------------- vss 策略 ---------------- #
    def _shadow_create(self, volume: str) -> Dict[str, str]:
        script = _PS_SHADOW_CREATE.replace("__VOLUME__", volume.replace("\\", "\\\\"))
        proc = run_powershell(script, timeout=180)
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        res: Dict[str, str] = {"raw": out.strip()[:800], "id": "", "device": ""}
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("SHADOW_ID="):
                res["id"] = line.split("=", 1)[1].strip()
            elif line.startswith("SHADOW_DEVICE="):
                res["device"] = line.split("=", 1)[1].strip()
        return res

    def _shadow_delete(self, shadow_id: str) -> None:
        script = _PS_SHADOW_DELETE.replace("__SHADOW_ID__", shadow_id)
        try:
            run_powershell(script, timeout=60)
        except Exception:  # noqa: BLE001
            pass

    def _do_vss(self, rec: BackupRecord, case_dir: Path, dry: bool) -> None:
        if sys.platform != "win32":
            rec.errors.append("vss strategy is Windows-only (改用 strategy=copy 或 command)")
            return
        if not self.caps.get("shadow_copy"):
            rec.errors.append("vssadmin/robocopy 不可用，无法使用 VSS 策略")
            return
        volume = self._volume_of(rec.targets[0]) if rec.targets else "C:\\"
        if dry:
            for t in rec.targets:
                rel = os.path.relpath(str(t), volume.rstrip("\\") + "\\")
                src = f"%SHADOW%\\{rel}"
                dst = case_dir / self._safe_label(str(t))
                rec.pairs.append({"target": str(t), "stored": dst.name})
                rec.commands.append(f"robocopy \"{src}\" \"{dst}\" /E /COPY:DAT /R:1 /W:1 /NFL /NDL /NP")
            rec.commands.insert(
                0, "powershell -NoProfile -EncodedCommand <Get-CimInstance Win32_ShadowCopy | "
                   "Invoke-CimMethod Create(Volume='%s', Context='ClientAccessible')>" % volume)
            return

        shadow = self._shadow_create(volume)
        rec.shadow_id = shadow.get("id", "")
        rec.shadow_device = shadow.get("device", "")
        if not rec.shadow_device:
            rec.errors.append(f"VSS 卷影创建失败：{shadow.get('raw')}")
            return
        robocopy = tool_path("robocopy") or "robocopy.exe"
        try:
            for t in rec.targets:
                rel = os.path.relpath(str(t), volume.rstrip("\\") + "\\")
                src = f"{rec.shadow_device.rstrip(chr(92))}\\{rel}"
                dst = case_dir / self._safe_label(str(t))
                rec.pairs.append({"target": str(t), "stored": dst.name})
                argv = [robocopy, src, str(dst), "/E", "/COPY:DAT", "/R:1", "/W:1",
                        "/NFL", "/NDL", "/NP", "/NJH", "/NJS"]
                rec.commands.append(" ".join(argv))
                try:
                    proc = subprocess.run(argv, capture_output=True, timeout=1800, check=False)
                except (OSError, subprocess.SubprocessError) as exc:
                    rec.errors.append(f"robocopy {t}: {exc}")
                    continue
                if proc.returncode > 7:  # robocopy: 0-7 都是成功
                    rec.errors.append(f"robocopy exit {proc.returncode}: {t}")
                    continue
                for root, _d, files in os.walk(dst):
                    rec.copied_files += len(files)
                    for fn in files:
                        try:
                            rec.copied_bytes += (Path(root) / fn).stat().st_size
                        except OSError:
                            pass
        finally:
            if not self.cfg.keep_shadow and rec.shadow_id:
                self._shadow_delete(rec.shadow_id)

    # ------------------------------------------------------------------ #
    # 恢复计划 / 恢复（两阶段）
    # ------------------------------------------------------------------ #
    def load_manifest(self, case_id: str) -> Dict[str, Any]:
        p = self.dest_root / case_id / "backup_manifest.json"
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def restore_plan(self, case_id: str) -> str:
        """生成恢复脚本（只写文件，不执行）。返回脚本路径。"""
        man = self.load_manifest(case_id)
        case_dir = self.dest_root / case_id
        pairs = man.get("pairs") or []
        lines: List[str] = []
        if sys.platform == "win32":
            lines += [
                "# restore plan generated by blue-team-agent incident.backup",
                f"# case: {case_id}  created: {_now_iso()}",
                "# Review every line BEFORE running. Run in an elevated PowerShell.",
                "# robocopy exit codes 0-7 mean success.",
                "",
            ]
            for p in pairs:
                src = str(Path(case_dir) / str(p.get("stored", "")))
                dst = str(p.get("target", ""))
                lines.append(f'robocopy "{src}" "{dst}" /E /COPY:DAT /R:1 /W:1 /NP')
            path = case_dir / f"restore_{case_id}.ps1"
        else:
            lines += ["#!/bin/sh", f"# restore plan for case {case_id} ({_now_iso()})", ""]
            for p in pairs:
                src = str(Path(case_dir) / str(p.get("stored", "")))
                dst = str(p.get("target", ""))
                lines.append(f'cp -a "{src}/." "{dst}/"')
            path = case_dir / f"restore_{case_id}.sh"
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        except OSError:
            pass
        return str(path)

    def restore(self, case_id: str, *, confirm: bool = False,
                dry_run: bool = True) -> Dict[str, Any]:
        plan = self.restore_plan(case_id)
        man = self.load_manifest(case_id)
        pairs = man.get("pairs") or []
        case_dir = self.dest_root / case_id
        if not confirm:
            return {"ok": False, "dry_run": True, "plan": plan,
                    "error": "恢复需两阶段确认：阅读恢复脚本后传 confirm=True"}
        if dry_run:
            return {"ok": True, "dry_run": True, "plan": plan,
                    "commands": [f"{case_dir / p.get('stored', '')} -> {p.get('target', '')}"
                                 for p in pairs]}
        results = []
        ok = True
        for p in pairs:
            src = case_dir / str(p.get("stored", ""))
            dst = Path(str(p.get("target", "")))
            try:
                if src.is_dir():
                    shutil.copytree(src, dst, dirs_exist_ok=True)
                elif src.is_file():
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
                else:
                    ok = False
                    results.append({"stored": str(src), "error": "missing"})
                    continue
                results.append({"stored": str(src), "target": str(dst), "ok": True})
            except OSError as exc:
                ok = False
                results.append({"stored": str(src), "target": str(dst), "error": str(exc)})
        return {"ok": ok, "dry_run": False, "plan": plan, "results": results}

    def list_backups(self) -> List[str]:
        if not self.dest_root.is_dir():
            return []
        return sorted(p.name for p in self.dest_root.iterdir() if p.is_dir())
