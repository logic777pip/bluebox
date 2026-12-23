#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incident — 事件响应：证据保全（含样本）、VSS 卷影/文件备份、恢复计划、告警联动。

  incident.evidence   EvidenceVault：按 case_id 存证（text/json/file/sample）+ SHA-256 清单 + 校验
  incident.backup     BackupManager：VSS 卷影复制 / 目录复制 / 自定义命令 三种策略 + 恢复计划
  incident.responder  IncidentResponder：告警 → 证据 → 样本 → 备份 → 邮件 → 结案清单

自检：python -m incident.cli selftest
"""

from __future__ import annotations

from .backup import BackupConfig, BackupManager, BackupRecord, default_targets  # noqa: F401
from .evidence import (  # noqa: F401
    EvidenceEntry,
    EvidenceVault,
    collect_system_snapshot,
)
from .responder import IncidentResponder, ResponderConfig  # noqa: F401

__all__ = [
    "EvidenceVault", "EvidenceEntry", "collect_system_snapshot",
    "BackupManager", "BackupConfig", "BackupRecord", "default_targets",
    "IncidentResponder", "ResponderConfig",
]
