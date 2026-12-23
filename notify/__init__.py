#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""notify — 告警通知（邮件）与派发/去重/审计。

配置见 `notify/config.yaml`；自检 `python -m notify.cli selftest`。
"""

from __future__ import annotations

from .dispatcher import AlertDispatcher, AlertEvent, build_dispatcher  # noqa: F401
from .email_alert import EmailAlert, EmailConfig, SendResult  # noqa: F401

__all__ = [
    "EmailConfig", "EmailAlert", "SendResult",
    "AlertEvent", "AlertDispatcher", "build_dispatcher",
]
