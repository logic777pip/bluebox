#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incident/responder.py — 事件响应编排：告警 → 证据保全 → 样本存档 → 备份 → 通知 → 结案清单。

被 Agent 调用（确认攻击/高危可疑时）或由 CLI 手工调用。整个流程只读被检系统、
落盘到本地证据库与备份目录；恢复（写回）必须人工确认（见 incident.backup.restore）。
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .backup import BackupConfig, BackupManager
from .evidence import EvidenceVault, collect_system_snapshot

__all__ = ["ResponderConfig", "IncidentResponder"]


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


@dataclass
class ResponderConfig:
    enabled: bool = True
    collect_snapshot: bool = True
    auto_backup_verdicts: List[str] = field(default_factory=lambda: ["attack"])
    max_samples: int = 20
    mask_ip: bool = True
    snapshot_max_processes: int = 200

    @classmethod
    def from_dict(cls, raw: Optional[Dict[str, Any]]) -> "ResponderConfig":
        raw = raw or {}
        return cls(
            enabled=bool(raw.get("enabled", True)),
            collect_snapshot=bool(raw.get("collect_snapshot", True)),
            auto_backup_verdicts=[str(v) for v in (raw.get("auto_backup_verdicts")
                                                   or ["attack"])],
            max_samples=int(raw.get("max_samples") or 20),
            mask_ip=bool(raw.get("mask_ip", True)),
            snapshot_max_processes=int(raw.get("snapshot_max_processes") or 200),
        )


class IncidentResponder:
    def __init__(self, vault: Optional[EvidenceVault] = None,
                 backup: Optional[BackupManager] = None,
                 dispatcher: Any = None,
                 cfg: Optional[ResponderConfig] = None,
                 root: Optional[Path] = None) -> None:
        self.root = Path(root) if root else Path(__file__).resolve().parents[1]
        self.cfg = cfg or ResponderConfig()
        self.vault = vault or EvidenceVault(self.root / "logs" / "evidence",
                                            mask_ip=self.cfg.mask_ip)
        self.backup = backup
        self.dispatcher = dispatcher

    # ------------------------------------------------------------------ #
    def handle(self, case_id: Optional[str] = None, *, alert: str = "",
               verdict: str = "unclear", severity: str = "MEDIUM",
               answer: str = "", details: Optional[Dict[str, Any]] = None,
               samples: Optional[List[str]] = None, do_backup: Optional[bool] = None,
               alert_event: Any = None, source: str = "agent") -> Dict[str, Any]:
        if not self.cfg.enabled:
            return {"ok": False, "skipped": True, "reason": "responder disabled"}
        verdict_l = str(verdict or "unclear").lower()
        cid = self.vault.create_case(case_id, meta={
            "verdict": verdict_l, "severity": severity, "source": source,
            "created_by": "incident.responder",
        })
        out: Dict[str, Any] = {"ok": True, "case_id": cid,
                               "evidence_dir": str(self.vault.case_dir(cid)),
                               "samples": [], "sample_errors": []}

        # 1) 告警与分析结论
        self.vault.add_text(cid, "alert.txt", alert or "(empty alert)", note="原始告警文本（已脱敏）")
        self.vault.add_json(cid, "analysis.json", {
            "verdict": verdict_l, "severity": severity, "answer": answer,
            "details": details or {}, "source": source, "recorded_at": _now_iso(),
        }, note="本地/线上分析结论")

        # 2) 系统快照（进程/连接/启动项相关）
        if self.cfg.collect_snapshot:
            try:
                snap = collect_system_snapshot(include_processes=True,
                                               include_connections=True,
                                               max_processes=self.cfg.snapshot_max_processes,
                                               mask_ip=self.cfg.mask_ip)
                self.vault.add_json(cid, "system_snapshot.json", snap, note="系统快照")
            except Exception as exc:  # noqa: BLE001
                self.vault.add_json(cid, "system_snapshot_error.json",
                                    {"error": f"{type(exc).__name__}: {exc}"})

        # 3) 攻击样本保全
        for sp in (samples or [])[: self.cfg.max_samples]:
            try:
                e = self.vault.add_sample(cid, sp, note="自动保全样本")
                out["samples"].append({"path": str(sp), "sha256": e.sha256, "size": e.size})
            except Exception as exc:  # noqa: BLE001
                out["sample_errors"].append({"path": str(sp), "error": f"{type(exc).__name__}: {exc}"})

        # 4) 备份（VSS/复制/自定义命令）
        need_backup = verdict_l in self.cfg.auto_backup_verdicts if do_backup is None else bool(do_backup)
        out["backup"] = None
        if need_backup and self.backup is not None:
            try:
                rec = self.backup.create(cid)
                out["backup"] = rec.to_dict()
            except Exception as exc:  # noqa: BLE001
                out["backup"] = {"ok": False, "errors": [f"{type(exc).__name__}: {exc}"]}

        # 5) 告警邮件（由调用方给 dispatcher，或传 alert_event）
        out["alert"] = None
        if self.dispatcher is not None:
            try:
                if alert_event is None:
                    from notify.dispatcher import AlertEvent  # noqa: PLC0415
                    alert_event = AlertEvent(
                        case_id=cid, title=f"[{severity}] {verdict_l} - blue-team-agent",
                        verdict=verdict_l, severity=severity, alert_text=alert,
                        summary=str(answer or "")[:800], details=details or {},
                        source=source, attack_strict=bool((details or {}).get("attack_strict")),
                    )
                out["alert"] = self.dispatcher.dispatch(alert_event)
            except Exception as exc:  # noqa: BLE001
                out["alert"] = {"ok": False, "sent": False,
                                "error": f"{type(exc).__name__}: {exc}"}

        # 6) 结案清单
        manifest_before = self.vault.load_manifest(cid)
        entries_before = manifest_before.get("entries") or []
        self.vault.add_json(cid, "response_summary.json", {
            "case_id": cid, "verdict": verdict_l, "severity": severity,
            "entries_before_summary": len(entries_before),
            "samples": len(out["samples"]), "backup_ok": (out["backup"] or {}).get("ok"),
            "alert_sent": bool((out["alert"] or {}).get("sent")),
            "finished_at": _now_iso(),
        }, note="响应摘要")
        final = self.vault.finalize(cid)
        out["entries"] = len(final.get("entries") or [])
        out["manifest"] = str(self.vault.manifest_path(cid))
        return out
