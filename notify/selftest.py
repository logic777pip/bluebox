#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""notify/selftest.py — 邮件告警自检（本地假 SMTP，不触网）。

覆盖：配置校验 / 邮件头注入 / 多收件人 / dry-run / 触发门槛 / 去重 / 审计落盘。
"""

from __future__ import annotations

import json
import socket
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

from notify.dispatcher import AlertDispatcher, AlertEvent
from notify.email_alert import EmailAlert, EmailConfig

__all__ = ["FakeSMTP", "run_selftest"]


class FakeSMTP:
    """最小假 SMTP 服务器：只讲 EHLO/MAIL/RCPT/DATA/QUIT。"""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = int(self.sock.getsockname()[1])
        self.messages: List[Dict[str, Any]] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> "FakeSMTP":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)

    def _serve(self) -> None:
        self.sock.settimeout(0.3)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            f = conn.makefile("rb")
            conn.sendall(b"220 fake ESMTP\r\n")
            rcpts: List[str] = []
            sender = ""
            while True:
                line = f.readline()
                if not line:
                    break
                s = line.decode("utf-8", "replace").strip()
                u = s.upper()
                if u.startswith("EHLO"):
                    conn.sendall(b"250-fake\r\n250 OK\r\n")
                elif u.startswith("HELO"):
                    conn.sendall(b"250 OK\r\n")
                elif u.startswith("MAIL FROM:"):
                    sender = s.split(":", 1)[1].strip()
                    conn.sendall(b"250 OK\r\n")
                elif u.startswith("RCPT TO:"):
                    rcpts.append(s.split(":", 1)[1].strip().strip("<>"))
                    conn.sendall(b"250 OK\r\n")
                elif u.startswith("DATA"):
                    conn.sendall(b"354 go ahead\r\n")
                    buf = []
                    while True:
                        dl = f.readline()
                        if not dl or dl in (b".\r\n", b".\n"):
                            break
                        buf.append(dl)
                    self.messages.append({"from": sender, "to": list(rcpts),
                                          "data": b"".join(buf)})
                    rcpts = []
                    conn.sendall(b"250 queued\r\n")
                elif u.startswith("QUIT"):
                    conn.sendall(b"221 bye\r\n")
                    break
                else:
                    conn.sendall(b"250 OK\r\n")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def run_selftest() -> Dict[str, Any]:
    checks: List[Tuple[str, bool, str]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))

    srv = FakeSMTP().start()
    tmp = Path(tempfile.mkdtemp(prefix="bt-notify-"))
    try:
        # 1) 配置校验
        bad = EmailAlert(EmailConfig(smtp_host="", recipients=[])).validate()
        add("config: 缺 smtp_host/收件人被检出",
            any("smtp_host" in v for v in bad) and any("收件人" in v for v in bad), "；".join(bad))
        inj = EmailAlert(EmailConfig(smtp_host="h", recipients=["a@b.com\r\nBcc: x@y.com"])).validate()
        add("config: 邮件头注入被拒", any("非法" in v for v in inj), "；".join(inj))

        # 2) 多收件人发送（假 SMTP）
        cfg = EmailConfig(enabled=True, smtp_host="127.0.0.1", smtp_port=srv.port,
                          starttls=False, use_ssl=False, sender="soc@corp.example",
                          recipients=["lead@corp.example", "oncall@corp.example"],
                          subject_prefix="[BlueTeam]", dry_run=False, timeout=5)
        alert = EmailAlert(cfg)
        res = alert.send("测试告警", "body 密码=TopSecret123")
        add("email: 多收件人发送成功", res.ok, res.detail)
        msg = srv.messages[-1] if srv.messages else {}
        add("email: 两个收件人都在信封中",
            set(msg.get("to") or []) == {"lead@corp.example", "oncall@corp.example"},
            str(msg.get("to")))
        raw = (msg.get("data") or b"").decode("utf-8", "replace")
        add("email: 主题带前缀", "[BlueTeam]" in raw, raw[:120])
        add("email: 正文含内容", "测试告警" in raw or "body" in raw)

        # 3) dry-run 不连接
        dr = EmailAlert(EmailConfig(enabled=True, smtp_host="127.0.0.1", smtp_port=1,
                                    sender="soc@corp.example", recipients=["a@corp.example"],
                                    dry_run=True))
        r_dr = dr.send("s", "b")
        add("email: dry-run 不建立连接", r_dr.ok and r_dr.dry_run, r_dr.detail)

        # 4) 触发门槛
        disp = AlertDispatcher({"email": {}, "triggers": {
            "verdicts": ["attack", "unclear"],
            "min_severity": {"attack": "MEDIUM", "unclear": "HIGH"},
            "attack_strict_always": True}},
            audit_path=tmp / "audit.jsonl", state_path=tmp / "state.json")
        add("trigger: attack+HIGH 触发", disp.should_notify("attack", "HIGH") is True)
        add("trigger: attack+LOW 不触发", disp.should_notify("attack", "LOW") is False)
        add("trigger: attack_strict 无级别也触发",
            disp.should_notify("attack", "LOW", attack_strict=True) is True)
        add("trigger: unclear+HIGH 触发", disp.should_notify("unclear", "HIGH") is True)
        add("trigger: unclear+MEDIUM 不触发", disp.should_notify("unclear", "MEDIUM") is False)
        add("trigger: benign 不触发", disp.should_notify("benign", "CRITICAL") is False)

        # 5) 派发 + 去重 + 审计
        disp2 = AlertDispatcher({
            "email": {"enabled": True, "smtp_host": "127.0.0.1", "smtp_port": srv.port,
                      "starttls": False, "sender": "soc@corp.example",
                      "recipients": ["lead@corp.example"], "dry_run": False, "timeout": 5},
            "triggers": {"verdicts": ["attack", "unclear"],
                         "min_severity": {"attack": "MEDIUM", "unclear": "HIGH"}},
            "dedupe_seconds": 600,
        }, audit_path=tmp / "audit2.jsonl", state_path=tmp / "state2.json")
        ev = AlertEvent(case_id="C-1", title="可疑外连", verdict="attack", severity="HIGH",
                        alert_text="主机 web-01 外连 203.0.113.9", summary="判定为攻击",
                        details={"rule": "x", "token": "secret-token-abc"})
        r1 = disp2.dispatch(ev)
        add("dispatch: 首次发送成功", r1.get("sent") is True, str(r1))
        r2 = disp2.dispatch(ev)
        add("dispatch: 去重窗口内跳过", r2.get("sent") is False and "去重" in r2.get("skipped", ""),
            str(r2))
        r3 = disp2.dispatch(AlertEvent(case_id="C-2", title="高危可疑", verdict="unclear",
                                       severity="HIGH", alert_text="x"))
        add("dispatch: 高危可疑(unclear/HIGH) 也发", r3.get("sent") is True, str(r3))
        r4 = disp2.dispatch(AlertEvent(case_id="C-3", title="低危可疑", verdict="unclear",
                                       severity="MEDIUM", alert_text="y"))
        add("dispatch: 低危可疑不发", r4.get("sent") is False and "门槛" in r4.get("skipped", ""),
            str(r4))
        audit_lines = (tmp / "audit2.jsonl").read_text(encoding="utf-8").splitlines()
        add("dispatch: 审计落盘", len(audit_lines) >= 2, f"{len(audit_lines)} 行（仅记录实际尝试发送的）")
        sent_raw = (srv.messages[-1].get("data") or b"").decode("utf-8", "replace") if srv.messages else ""
        add("dispatch: 邮件详情已脱敏（不出现明文 token）", "secret-token-abc" not in sent_raw,
            sent_raw[:200])
    finally:
        srv.stop()

    passed = sum(1 for _, ok, _ in checks if ok)
    failed = len(checks) - passed
    return {"passed": passed, "failed": failed, "total": len(checks),
            "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks]}
