#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""notify/dispatcher.py — 告警派发：触发门槛 + 去重 + 邮件 + 审计。

触发门槛（企业口径，可配）
--------------------------
* `attack`（确认攻击）：严重度 ≥ `min_severity.attack`（默认 MEDIUM）→ 发；
  `attack_strict_always: true` 时，严格确认的攻击无论严重度都发。
* `unclear`（高危可疑）：严重度 ≥ `min_severity.unclear`（默认 HIGH）→ 发。
* `benign` / 低危 → 不发。

去重：同一 `(case_id, verdict, 告警指纹)` 在 `dedupe_seconds` 内只发一次（状态落盘，
重启后仍生效），避免告警风暴。审计落 `logs/alerts_audit.jsonl`（脱敏）。
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
import sys  # noqa: E402
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from notify.email_alert import EmailAlert, EmailConfig, SendResult  # noqa: E402
from security.sanitize import get_logger, mask_obj, mask_text  # noqa: E402

LOG = get_logger("notify.dispatcher")

__all__ = ["AlertEvent", "AlertDispatcher", "build_dispatcher", "SEVERITY_RANK"]

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass
class AlertEvent:
    case_id: str
    title: str
    verdict: str                       # attack | unclear | suspicious | benign
    severity: str = "MEDIUM"
    alert_text: str = ""
    summary: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    source: str = "agent"
    recipients: List[str] = field(default_factory=list)
    attack_strict: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AlertDispatcher:
    def __init__(self, cfg: Dict[str, Any], *, email: Optional[EmailAlert] = None,
                 audit_path: Optional[Path] = None, state_path: Optional[Path] = None,
                 root: Optional[Path] = None) -> None:
        self.cfg = cfg or {}
        self.root = Path(root) if root else PROJECT_ROOT
        self.email = email or EmailAlert(EmailConfig.from_dict(self.cfg.get("email") or {}))
        self.triggers = self.cfg.get("triggers") or {}
        self.dedupe_seconds = float(self.cfg.get("dedupe_seconds", 1800))
        ap = self.cfg.get("audit_path", "logs/alerts_audit.jsonl")
        sp = self.cfg.get("state_path", "logs/alerts_state.json")
        self.audit_path = Path(audit_path) if audit_path else (self.root / ap)
        self.state_path = Path(state_path) if state_path else (self.root / sp)
        self._sent: Dict[str, float] = {}
        self._load_state()

    # ------------------------------------------------------------------ #
    def _load_state(self) -> None:
        try:
            if self.state_path.exists():
                data = json.loads(self.state_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._sent = {str(k): float(v) for k, v in data.items()}
        except (json.JSONDecodeError, OSError, ValueError):
            self._sent = {}

    def _save_state(self) -> None:
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(json.dumps(self._sent, ensure_ascii=False),
                                       encoding="utf-8")
        except OSError:
            pass

    # ------------------------------------------------------------------ #
    def should_notify(self, verdict: str, severity: str, attack_strict: bool = False) -> bool:
        v = str(verdict or "").lower()
        allowed = {str(x).lower() for x in (self.triggers.get("verdicts") or ["attack", "unclear"])}
        if v not in allowed:
            return False
        min_map = self.triggers.get("min_severity") or {"attack": "MEDIUM", "unclear": "HIGH"}
        if v == "attack" and attack_strict and bool(self.triggers.get("attack_strict_always", True)):
            return True
        need = str(min_map.get(v, "HIGH")).upper()
        return SEVERITY_RANK.get(str(severity).upper(), 0) >= SEVERITY_RANK.get(need, 99)

    # ------------------------------------------------------------------ #
    @staticmethod
    def _fingerprint(ev: AlertEvent) -> str:
        raw = f"{ev.case_id}|{ev.verdict}|{ev.alert_text[:400]}|{ev.title}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def _build_body(self, ev: AlertEvent, now: float) -> str:
        details = mask_obj(ev.details or {})
        lines = [
            "蓝队应急告警通知（自动发送）",
            "",
            f"时间: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now))}",
            f"案件: {ev.case_id}",
            f"判定: {ev.verdict}" + ("（严格确认）" if ev.attack_strict else ""),
            f"严重度: {ev.severity}",
            f"来源: {ev.source}",
            "",
            "—— 摘要 ——",
            (ev.summary or ev.alert_text or "(无)").strip()[:2000],
            "",
            "—— 详情（脱敏）——",
            json.dumps(details, ensure_ascii=False, indent=2)[:6000] if details else "(无)",
            "",
            "—— 原始告警（脱敏）——",
            mask_text(ev.alert_text or "", mask_ip=False)[:4000] or "(无)",
            "",
            "⚠ 本邮件由自动系统发送。不可逆处置动作仍需人工两阶段确认。",
        ]
        return "\n".join(lines)

    def dispatch(self, ev: AlertEvent) -> Dict[str, Any]:
        now = time.time()
        if not self.should_notify(ev.verdict, ev.severity, ev.attack_strict):
            return {"sent": False, "skipped": "未达触发门槛", "verdict": ev.verdict,
                    "severity": ev.severity}

        fp = self._fingerprint(ev)
        last = self._sent.get(fp, 0.0)
        if self.dedupe_seconds > 0 and (now - last) < self.dedupe_seconds:
            return {"sent": False, "skipped": "去重窗口内已发送过", "fingerprint": fp}

        subject = f"[{ev.severity}][{ev.verdict}] {ev.title} ({ev.case_id})"
        body = self._build_body(ev, now)
        res: SendResult = self.email.send(subject, body, recipients=ev.recipients or None)

        if res.ok and not res.dry_run:
            self._sent[fp] = now
            self._save_state()

        rec = {
            "ts": now, "case_id": ev.case_id, "title": ev.title, "verdict": ev.verdict,
            "severity": ev.severity, "attack_strict": ev.attack_strict, "source": ev.source,
            "emails": res.recipients, "sent": bool(res.ok and not res.dry_run),
            "dry_run": res.dry_run, "ok": res.ok, "detail": mask_text(res.detail)[:300],
            "message_id": res.message_id,
        }
        try:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError:
            pass
        return {"sent": rec["sent"], "dry_run": res.dry_run, "ok": res.ok,
                "detail": res.detail, "recipients": res.recipients, "fingerprint": fp}


def build_dispatcher(cfg: Dict[str, Any], *, root: Optional[Path] = None) -> Optional[AlertDispatcher]:
    if not isinstance(cfg, dict) or not cfg:
        return None
    email_cfg = cfg.get("email") or {}
    if not bool(email_cfg.get("enabled", False)):
        return None
    return AlertDispatcher(cfg, root=root)
