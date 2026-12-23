#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""notify/email_alert.py — SMTP 告警邮件（多收件人 / STARTTLS / 凭据走环境变量）。

安全约定
--------
* 用户名/密码只从环境变量读（R4），**不写进配置文件**；缺失时尝试匿名投递
  （内网 relay 常见），auth 失败则如实报错。
* 拒绝标题/地址中的 CR/LF（防邮件头注入）。
* `dry_run: true` 时不建立 SMTP 连接，只返回计划（用于演练与自检）。
* 发送失败**不重试**：重试可能造成重复告警；调用方记录失败并由审计留痕。
"""

from __future__ import annotations

import os
import re
import smtplib
from dataclasses import asdict, dataclass, field
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

__all__ = ["EmailConfig", "SendResult", "EmailAlert"]

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


@dataclass
class EmailConfig:
    enabled: bool = True
    smtp_host: str = ""
    smtp_port: int = 587
    starttls: bool = True
    use_ssl: bool = False
    username_env: str = "BT_SMTP_USER"
    password_env: str = "BT_SMTP_PASS"
    sender: str = ""
    recipients: List[str] = field(default_factory=list)
    subject_prefix: str = "[BlueTeam]"
    timeout: float = 15.0
    dry_run: bool = False

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "EmailConfig":
        raw = raw or {}
        to = raw.get("recipients") or raw.get("to") or []
        if isinstance(to, str):
            to = [t.strip() for t in to.split(",") if t.strip()]
        return cls(
            enabled=bool(raw.get("enabled", True)),
            smtp_host=str(raw.get("smtp_host") or ""),
            smtp_port=int(raw.get("smtp_port", 587)),
            starttls=bool(raw.get("starttls", True)),
            use_ssl=bool(raw.get("use_ssl", False)),
            username_env=str(raw.get("username_env") or "BT_SMTP_USER"),
            password_env=str(raw.get("password_env") or "BT_SMTP_PASS"),
            sender=str(raw.get("sender") or ""),
            recipients=[str(r).strip() for r in to if str(r).strip()],
            subject_prefix=str(raw.get("subject_prefix") or "[BlueTeam]"),
            timeout=float(raw.get("timeout", 15.0)),
            dry_run=bool(raw.get("dry_run", False)),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SendResult:
    ok: bool
    detail: str = ""
    dry_run: bool = False
    recipients: List[str] = field(default_factory=list)
    message_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _is_safe_header(value: str) -> bool:
    return "\r" not in value and "\n" not in value and len(value) <= 900


class EmailAlert:
    def __init__(self, cfg: EmailConfig) -> None:
        self.cfg = cfg

    # -- 校验 -- #
    def validate(self) -> List[str]:
        v: List[str] = []
        if not self.cfg.enabled:
            return ["email.enabled=false"]
        if not self.cfg.smtp_host:
            v.append("缺少 smtp_host")
        if not (1 <= int(self.cfg.smtp_port) <= 65535):
            v.append("smtp_port 非法")
        recips = list(self.cfg.recipients or [])
        if not recips:
            v.append("缺少收件人 recipients")
        for r in recips:
            if not _is_safe_header(r) or not _EMAIL_RE.match(r):
                v.append(f"收件人地址非法: {r!r}")
        if self.cfg.sender and (not _is_safe_header(self.cfg.sender)
                                or not _EMAIL_RE.match(self.cfg.sender)):
            v.append(f"发件人地址非法: {self.cfg.sender!r}")
        return v

    def _credentials(self) -> Tuple[str, str]:
        user = os.environ.get(self.cfg.username_env, "")
        password = os.environ.get(self.cfg.password_env, "")
        return user, password

    # -- 发送 -- #
    def send(self, subject: str, body: str, *,
             recipients: Optional[List[str]] = None,
             attachments: Optional[List[Tuple[str, bytes, str]]] = None) -> SendResult:
        if not self.cfg.enabled:
            return SendResult(ok=False, detail="email 未启用")
        if self.cfg.dry_run:
            # dry-run 是演练模式：不建立 SMTP 连接，也不会因为占位配置（缺 host/收件人）而失败，
            # 只在 detail 里写明配置尚缺什么（真实发送才强制校验）。
            viol = self.validate()
            recips = [str(r).strip() for r in (recipients or self.cfg.recipients)
                      if str(r).strip()]
            detail = "dry-run：未建立 SMTP 连接"
            if viol:
                detail += "（配置未完成：" + "；".join(viol) + "）"
            return SendResult(ok=True, detail=detail, dry_run=True, recipients=recips)
        viol = self.validate()
        if viol:
            return SendResult(ok=False, detail="；".join(viol))

        sender = self.cfg.sender or "blue-team@localhost"
        recips = [str(r).strip() for r in (recipients or self.cfg.recipients) if str(r).strip()]
        subject_full = f"{self.cfg.subject_prefix} {subject}".strip()
        if not _is_safe_header(subject_full):
            return SendResult(ok=False, detail="邮件主题含非法换行")
        for r in recips:
            if not _is_safe_header(r) or not _EMAIL_RE.match(r):
                return SendResult(ok=False, detail=f"收件人地址非法: {r!r}")

        msg = EmailMessage()
        msg["From"] = sender
        msg["To"] = ", ".join(recips)
        msg["Subject"] = subject_full
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain="blue-team")
        msg.set_content(body)
        for filename, data, mime in attachments or []:
            maintype, _, subtype = (mime or "application/octet-stream").partition("/")
            try:
                msg.add_attachment(data, maintype=maintype or "application",
                                   subtype=subtype or "octet-stream", filename=filename)
            except Exception as exc:  # noqa: BLE001
                return SendResult(ok=False, detail=f"附件 {filename} 添加失败: {exc}")

        user, password = self._credentials()
        try:
            if self.cfg.use_ssl:
                server = smtplib.SMTP_SSL(self.cfg.smtp_host, self.cfg.smtp_port,
                                          timeout=self.cfg.timeout)
            else:
                server = smtplib.SMTP(self.cfg.smtp_host, self.cfg.smtp_port,
                                      timeout=self.cfg.timeout)
            try:
                server.ehlo()
                if self.cfg.starttls and not self.cfg.use_ssl and server.has_extn("starttls"):
                    server.starttls()
                    server.ehlo()
                if user and password:
                    server.login(user, password)
                server.send_message(msg, from_addr=sender, to_addrs=recips)
            finally:
                try:
                    server.quit()
                except Exception:  # noqa: BLE001
                    try:
                        server.close()
                    except Exception:  # noqa: BLE001
                        pass
        except smtplib.SMTPException as exc:
            return SendResult(ok=False, detail=f"SMTP 失败: {type(exc).__name__}: {exc}",
                              recipients=recips)
        except OSError as exc:
            return SendResult(ok=False, detail=f"SMTP 连接失败: {exc}", recipients=recips)
        return SendResult(ok=True, detail="已发送", recipients=recips,
                          message_id=str(msg.get("Message-ID", "")))
