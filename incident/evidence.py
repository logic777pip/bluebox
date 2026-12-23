#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incident/evidence.py — 证据库（EvidenceVault）：按 case 存证、SHA-256 清单、样本只读保全。

设计原则：
  * 一切写入都记 SHA-256 + 大小 + 时间，manifest.json 可离线校验（tamper-evident）。
  * 文件名做净化（禁止路径穿越），样本进 samples/ 并设只读（Windows 用 FILE_ATTRIBUTE_READONLY）。
  * 存证内容统一过 `security.sanitize.mask_obj`（脱敏凭据；IP 是否脱敏可配）。
  * 本模块只做本地只读采集 + 落盘，不修改被取证系统。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from security.sanitize import mask_obj  # noqa: E402

__all__ = ["EvidenceEntry", "EvidenceVault", "collect_system_snapshot",
           "make_case_id", "DEFAULT_ROOT"]

DEFAULT_ROOT = PROJECT_ROOT / "logs" / "evidence"
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._\-]+")
_CASE_ID = re.compile(r"[^A-Za-z0-9._\-]+")


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def safe_case_id(case_id: str) -> str:
    cid = _CASE_ID.sub("_", str(case_id or "").strip())[:80].strip("._")
    return cid or make_case_id()


def safe_name(name: str, default: str = "item.txt") -> str:
    n = _SAFE_NAME.sub("_", str(name or "").replace("\\", "/").split("/")[-1]).strip("._")
    return (n or default)[:120]


def make_case_id(prefix: str = "IR") -> str:
    return f"{prefix}-{time.strftime('%Y%m%d-%H%M%S')}-{os.urandom(2).hex()}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class EvidenceEntry:
    name: str
    kind: str                 # text | json | file | sample
    rel_path: str
    sha256: str
    size: int
    added_at: str = field(default_factory=_now_iso)
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class EvidenceVault:
    def __init__(self, root: Optional[Path] = None, *, mask_ip: bool = True) -> None:
        self.root = Path(root) if root else DEFAULT_ROOT
        self.mask_ip = bool(mask_ip)

    # ------------------------------------------------------------------ #
    # case 管理
    # ------------------------------------------------------------------ #
    def case_dir(self, case_id: str) -> Path:
        return self.root / safe_case_id(case_id)

    def manifest_path(self, case_id: str) -> Path:
        return self.case_dir(case_id) / "manifest.json"

    def load_manifest(self, case_id: str) -> Dict[str, Any]:
        p = self.manifest_path(case_id)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_manifest(self, case_id: str, manifest: Dict[str, Any]) -> None:
        p = self.manifest_path(case_id)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    def create_case(self, case_id: Optional[str] = None,
                    meta: Optional[Dict[str, Any]] = None) -> str:
        cid = safe_case_id(case_id) if case_id else make_case_id()
        d = self.case_dir(cid)
        d.mkdir(parents=True, exist_ok=True)
        (d / "samples").mkdir(exist_ok=True)
        existing = self.load_manifest(cid)
        manifest = existing or {
            "case_id": cid, "created_at": _now_iso(), "closed_at": None,
            "meta": {}, "entries": [],
        }
        if meta:
            manifest.setdefault("meta", {}).update(mask_obj(meta, mask_ip=self.mask_ip))
        self._save_manifest(cid, manifest)
        return cid

    def list_cases(self) -> List[str]:
        if not self.root.is_dir():
            return []
        return sorted(p.name for p in self.root.iterdir() if p.is_dir())

    # ------------------------------------------------------------------ #
    # 存证
    # ------------------------------------------------------------------ #
    def _record(self, case_id: str, entry: EvidenceEntry) -> EvidenceEntry:
        manifest = self.load_manifest(case_id)
        if not manifest:
            self.create_case(case_id)
            manifest = self.load_manifest(case_id)
        entries = manifest.setdefault("entries", [])
        entries.append(entry.to_dict())
        self._save_manifest(case_id, manifest)
        return entry

    def _write_bytes(self, case_id: str, rel: str, data: bytes, name: str, kind: str,
                     note: str) -> EvidenceEntry:
        d = self.case_dir(case_id)
        target = d / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        entry = EvidenceEntry(name=name, kind=kind, rel_path=rel, sha256=sha256_bytes(data),
                              size=len(data), note=note)
        return self._record(case_id, entry)

    def add_text(self, case_id: str, name: str, text: str, note: str = "") -> EvidenceEntry:
        clean = safe_name(name, "text.txt")
        safe_text = str(mask_obj(str(text or ""), mask_ip=self.mask_ip))
        return self._write_bytes(case_id, clean, safe_text.encode("utf-8"), clean, "text", note)

    def add_json(self, case_id: str, name: str, obj: Any, note: str = "") -> EvidenceEntry:
        clean = safe_name(name, "data.json")
        if not clean.lower().endswith(".json"):
            clean += ".json"
        masked = mask_obj(obj, mask_ip=self.mask_ip)
        data = json.dumps(masked, ensure_ascii=False, indent=2, default=str).encode("utf-8")
        return self._write_bytes(case_id, clean, data, clean, "json", note)

    def add_file(self, case_id: str, src_path: str | Path, name: Optional[str] = None,
                 note: str = "") -> EvidenceEntry:
        src = Path(src_path)
        if not src.is_file():
            raise FileNotFoundError(f"证据文件不存在：{src}")
        clean = safe_name(name or src.name)
        data = src.read_bytes()
        return self._write_bytes(case_id, clean, data, clean, "file",
                                 note or f"copied from {src.name}")

    def add_sample(self, case_id: str, src_path: str | Path,
                   note: str = "", max_bytes: int = 100 * 1024 * 1024) -> EvidenceEntry:
        """攻击样本保全：samples/<sha16>_<原名>，只读属性，存 SHA-256。"""
        src = Path(src_path)
        if not src.is_file():
            raise FileNotFoundError(f"样本文件不存在：{src}")
        size = src.stat().st_size
        if size > max_bytes:
            raise ValueError(f"样本过大（{size} > {max_bytes}），拒绝复制")
        data = src.read_bytes()
        digest = sha256_bytes(data)
        clean = safe_name(src.name, "sample.bin")
        rel = f"samples/{digest[:16]}_{clean}"
        entry = self._write_bytes(case_id, rel, data, clean, "sample", note)
        target = self.case_dir(case_id) / rel
        try:
            os.chmod(target, stat.S_IREAD)
        except OSError:
            pass
        if sys.platform == "win32":
            try:
                import ctypes  # noqa: PLC0415
                attrs = ctypes.windll.kernel32.GetFileAttributesW(str(target))
                if attrs != -1:
                    ctypes.windll.kernel32.SetFileAttributesW(str(target), attrs | 0x1)
            except Exception:  # noqa: BLE001
                pass
        # 样本描述单独记一份（不进 manifest 正文，便于审计）
        meta = self.case_dir(case_id) / "samples" / f"{digest[:16]}.json"
        meta.write_text(json.dumps({
            "sha256": digest, "size": size, "original_name": src.name,
            "original_path_at_capture": str(src), "note": note, "added_at": _now_iso(),
            "stored_rel": rel,
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        return entry

    # ------------------------------------------------------------------ #
    # 结案 / 校验
    # ------------------------------------------------------------------ #
    def finalize(self, case_id: str) -> Dict[str, Any]:
        manifest = self.load_manifest(case_id)
        manifest["closed_at"] = _now_iso()
        entries = manifest.get("entries") or []
        manifest["summary"] = {
            "entries": len(entries),
            "samples": sum(1 for e in entries if e.get("kind") == "sample"),
            "total_bytes": sum(int(e.get("size") or 0) for e in entries),
        }
        self._save_manifest(case_id, manifest)
        return manifest

    def verify(self, case_id: str) -> Dict[str, Any]:
        """重算每个条目的 SHA-256 并与清单比对（发现篡改/缺失）。"""
        manifest = self.load_manifest(case_id)
        entries = manifest.get("entries") or []
        bad: List[Dict[str, Any]] = []
        for e in entries:
            p = self.case_dir(case_id) / str(e.get("rel_path") or "")
            if not p.is_file():
                bad.append({"rel_path": e.get("rel_path"), "error": "missing"})
                continue
            try:
                actual = sha256_file(p)
            except OSError as exc:
                bad.append({"rel_path": e.get("rel_path"), "error": str(exc)})
                continue
            if actual != e.get("sha256"):
                bad.append({"rel_path": e.get("rel_path"), "error": "sha256_mismatch",
                            "expected": e.get("sha256"), "actual": actual})
        return {"ok": not bad, "case_id": safe_case_id(case_id), "checked": len(entries),
                "bad": bad}


# ============================================================================ #
# 系统快照（只读，psutil；Windows 10/11 与 Linux 通用）
# ============================================================================ #
def collect_system_snapshot(*, include_processes: bool = True,
                            include_connections: bool = True,
                            max_processes: int = 300,
                            max_connections: int = 300,
                            mask_ip: bool = True) -> Dict[str, Any]:
    snap: Dict[str, Any] = {"collected_at": _now_iso(), "hostname": "", "platform": "",
                            "users": [], "processes": [], "connections": [], "listening": [],
                            "errors": []}
    try:
        import platform  # noqa: PLC0415
        snap["platform"] = platform.platform()
        snap["hostname"] = platform.node()
        from security.win_compat import os_info  # noqa: PLC0415
        info = os_info()
        snap["os"] = {"friendly_name": info.friendly_name, "family": info.family,
                      "build": info.build, "is_win10": info.is_win10, "is_win11": info.is_win11,
                      "arch": info.arch, "username": os.environ.get("USERNAME")
                      or os.environ.get("USER") or ""}
    except Exception as exc:  # noqa: BLE001
        snap["errors"].append(f"platform: {exc}")

    try:
        import psutil  # noqa: PLC0415
        snap["boot_time"] = psutil.boot_time()
        seen_users = set()
        for u in psutil.users():
            key = (u.name, getattr(u, "terminal", None))
            if key in seen_users:
                continue
            seen_users.add(key)
            snap["users"].append({"name": u.name, "host": getattr(u, "host", "") or "",
                                  "started": getattr(u, "started", None)})
        if include_processes:
            for p in psutil.process_iter(["pid", "ppid", "name", "username", "exe",
                                          "cmdline", "create_time", "memory_info"]):
                if len(snap["processes"]) >= max_processes:
                    break
                try:
                    info = p.info
                    mi = info.get("memory_info")
                    snap["processes"].append({
                        "pid": info.get("pid"), "ppid": info.get("ppid"),
                        "name": info.get("name"), "user": info.get("username"),
                        "exe": info.get("exe"),
                        "cmdline": " ".join(info.get("cmdline") or [])[:400],
                        "created": info.get("create_time"),
                        "rss": getattr(mi, "rss", None),
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        if include_connections:
            try:
                for c in psutil.net_connections(kind="inet"):
                    if len(snap["connections"]) >= max_connections:
                        break
                    snap["connections"].append({
                        "pid": c.pid, "status": c.status,
                        "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                        "raddr": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
                    })
            except (psutil.AccessDenied, OSError) as exc:
                snap["errors"].append(f"net_connections: {exc}")
    except Exception as exc:  # noqa: BLE001
        snap["errors"].append(f"psutil: {exc}")

    return mask_obj(snap, mask_ip=mask_ip)
