#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incident/selftest.py — 证据库 / 备份 / 恢复 / 响应编排 自检（临时目录，无外网）。"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from incident.backup import BackupConfig, BackupManager, default_targets
from incident.evidence import EvidenceVault, collect_system_snapshot
from incident.responder import IncidentResponder, ResponderConfig

__all__ = ["run_selftest"]


class _FakeDispatcher:
    def __init__(self) -> None:
        self.events: List[Any] = []

    def dispatch(self, event: Any) -> Dict[str, Any]:
        self.events.append(event)
        return {"ok": True, "sent": True, "detail": "fake-dispatch",
                "verdict": getattr(event, "verdict", None)}


def run_selftest() -> Dict[str, Any]:
    checks: List[Tuple[str, bool, str]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))

    tmp = Path(tempfile.mkdtemp(prefix="bt-incident-"))

    # ---------------- EvidenceVault ---------------- #
    vault = EvidenceVault(tmp / "evidence")
    cid = vault.create_case("IR-test-001", meta={"verdict": "attack", "Password": "p@ss"})
    add("vault: create_case 建立目录与 manifest",
        vault.case_dir(cid).is_dir() and vault.manifest_path(cid).is_file())
    m = vault.load_manifest(cid)
    add("vault: meta 脱敏（密码被掩码）",
        "p@ss" not in json.dumps(m.get("meta"), ensure_ascii=False), str(m.get("meta"))[:120])

    e1 = vault.add_text(cid, "alert.txt", "告警：主机 10.1.2.3 密码=SuperSecret123 被登录")
    txt = (vault.case_dir(cid) / e1.rel_path).read_text(encoding="utf-8")
    add("vault: add_text 写入并记录 sha256", len(e1.sha256) == 64 and e1.size > 0)
    add("vault: add_text 脱敏（中文密钥/密码）", "SuperSecret123" not in txt, txt[:120])
    add("vault: add_text IP 默认脱敏", "10.1.2.3" not in txt, txt[:120])

    e2 = vault.add_json(cid, "analysis", {"verdict": "attack", "score": 9})
    add("vault: add_json 自动补 .json", e2.rel_path.endswith(".json"))

    src_file = tmp / "sample.bin"
    src_file.write_bytes(b"MZ" + b"\x00" * 200 + b"payload-marker")
    e3 = vault.add_file(cid, src_file)
    add("vault: add_file 复制 + sha 一致",
        (vault.case_dir(cid) / e3.rel_path).read_bytes() == src_file.read_bytes())

    e4 = vault.add_sample(cid, src_file, note="测试样本")
    sample_path = vault.case_dir(cid) / e4.rel_path
    add("vault: add_sample 进 samples/ 且内容一致",
        e4.rel_path.startswith("samples/") and sample_path.read_bytes() == src_file.read_bytes(),
        e4.rel_path)
    add("vault: 样本描述 JSON 落盘",
        (vault.case_dir(cid) / "samples" / f"{e4.sha256[:16]}.json").is_file())

    e5 = vault.add_text(cid, "../../evil.txt", "x")
    add("vault: 文件名净化防路径穿越",
        ".." not in e5.rel_path and (vault.case_dir(cid) / e5.rel_path).is_file(), e5.rel_path)

    v = vault.verify(cid)
    add("vault: verify 全部通过", v["ok"] is True and v["checked"] >= 5, str(v)[:160])

    # 篡改检测
    victim = vault.case_dir(cid) / e1.rel_path
    victim.write_text(victim.read_text(encoding="utf-8") + "tampered", encoding="utf-8")
    v2 = vault.verify(cid)
    add("vault: verify 检出篡改", v2["ok"] is False and any(
        b.get("error") == "sha256_mismatch" for b in v2["bad"]), str(v2["bad"])[:160])
    fin = vault.finalize(cid)
    add("vault: finalize 写 summary",
        bool(fin.get("closed_at")) and (fin.get("summary") or {}).get("entries", 0) >= 5,
        str(fin.get("summary")))

    # ---------------- 快照 ---------------- #
    snap = collect_system_snapshot(max_processes=20, max_connections=20)
    add("snapshot: 含主机名与 OS 块",
        bool(snap.get("hostname")) and isinstance(snap.get("os"), dict)
        and bool((snap.get("os") or {}).get("friendly_name")),
        str(snap.get("os"))[:140])
    add("snapshot: 进程列表非空", isinstance(snap.get("processes"), list)
        and len(snap["processes"]) > 0, f"{len(snap.get('processes') or [])} 个")

    # ---------------- 备份：copy 策略 ---------------- #
    src_dir = tmp / "targets" / "conf"
    src_dir.mkdir(parents=True)
    (src_dir / "hosts").write_text("127.0.0.1 localhost\n", encoding="utf-8")
    (src_dir / "sub").mkdir()
    (src_dir / "sub" / "a.txt").write_text("alpha", encoding="utf-8")

    dest = tmp / "backups"
    bm_dry = BackupManager(BackupConfig(strategy="copy", dry_run=True,
                                        destination=str(dest)), root=tmp)
    rec_dry = bm_dry.create("C1", targets=[str(src_dir)])
    add("backup: copy dry-run 只出计划不复制",
        rec_dry.ok and rec_dry.dry_run and rec_dry.copied_files == 0
        and any("copy" in c for c in rec_dry.commands), str(rec_dry.commands)[:120])

    bm = BackupManager(BackupConfig(strategy="copy", dry_run=False,
                                    destination=str(dest)), root=tmp)
    rec = bm.create("C1", targets=[str(src_dir)])
    add("backup: copy 真实复制 2 文件",
        rec.ok and rec.copied_files == 2 and rec.copied_bytes > 0,
        f"files={rec.copied_files} bytes={rec.copied_bytes} err={rec.errors}")
    add("backup: manifest 落盘", Path(rec.manifest_path).is_file())
    add("backup: 备份内容可读", (dest / "C1" / rec.pairs[0]["stored"] / "hosts").is_file(),
        str(rec.pairs))

    plan = bm.restore_plan("C1")
    plan_text = Path(plan).read_text(encoding="utf-8")
    add("restore: 生成恢复脚本且含 robocopy/cp 指令",
        Path(plan).is_file() and ("robocopy" in plan_text or "cp -a" in plan_text), plan)
    r0 = bm.restore("C1", confirm=False)
    add("restore: 未确认 → 拒绝执行", r0["ok"] is False and "confirm" in str(r0.get("error")))
    r1 = bm.restore("C1", confirm=True, dry_run=True)
    add("restore: confirm+dry_run → 只返回命令", r1["ok"] is True and len(r1["commands"]) == 1)

    # 破坏源文件后真实恢复
    (src_dir / "hosts").write_text("CORRUPTED\n", encoding="utf-8")
    r2 = bm.restore("C1", confirm=True, dry_run=False)
    add("restore: confirm 真实写回后内容复原",
        r2["ok"] is True and (src_dir / "hosts").read_text(encoding="utf-8")
        == "127.0.0.1 localhost\n", str(r2.get("results"))[:160])

    # ---------------- 备份：command 策略 ---------------- #
    one_file = tmp / "single.txt"
    one_file.write_text("single-target", encoding="utf-8")
    cmd_tmpl = [sys.executable, "-c",
                "import shutil,sys;shutil.copyfile(sys.argv[1], sys.argv[2])",
                "{src}", "{dst}"]
    bm_cmd = BackupManager(BackupConfig(strategy="command", dry_run=False,
                                        destination=str(dest), command_template=cmd_tmpl),
                           root=tmp)
    rec_cmd = bm_cmd.create("C2", targets=[str(one_file)])
    add("backup: command 策略执行成功",
        rec_cmd.ok and rec_cmd.copied_files == 1 and not rec_cmd.errors,
        f"{rec_cmd.errors} {rec_cmd.commands}")

    # ---------------- 备份：vss 策略 ---------------- #
    bm_vss = BackupManager(BackupConfig(strategy="vss", dry_run=True,
                                        destination=str(dest)), root=tmp)
    rec_vss = bm_vss.create("C3", targets=[str(src_dir)])
    if sys.platform == "win32":
        add("backup: vss dry-run 生成卷影命令与 robocopy 计划",
            rec_vss.ok and any("Win32_ShadowCopy" in c for c in rec_vss.commands)
            and any(c.startswith("robocopy") for c in rec_vss.commands),
            str(rec_vss.commands)[:200])
    else:
        add("backup: 非 Windows 上 vss 如实报不可用",
            not rec_vss.ok and any("Windows-only" in e for e in rec_vss.errors),
            str(rec_vss.errors))
    dt = default_targets()
    add("backup: 默认目标非空", len(dt) >= 3, str(dt[:3]))

    # ---------------- Responder ---------------- #
    fake_disp = _FakeDispatcher()
    vault2 = EvidenceVault(tmp / "evidence2")
    bm2 = BackupManager(BackupConfig(strategy="copy", dry_run=False,
                                     destination=str(tmp / "backups2")), root=tmp)
    resp = IncidentResponder(vault=vault2, backup=bm2, dispatcher=fake_disp,
                             cfg=ResponderConfig(collect_snapshot=True), root=tmp)
    res = resp.handle("IR-resp-1", alert="检测到 mimikatz 内存特征 10.9.9.9",
                      verdict="attack", severity="HIGH", answer="确认攻击",
                      details={"attack_strict": True}, samples=[str(src_file)])
    add("responder: handle 成功且建案", res["ok"] is True and res["case_id"] == "IR-resp-1",
        str(res)[:200])
    add("responder: 证据条目 ≥ 5（告警/分析/快照/样本/摘要）", res["entries"] >= 5,
        str(res.get("entries")))
    add("responder: 样本保全 1 个", len(res.get("samples") or []) == 1, str(res["samples"]))
    add("responder: attack 触发备份且成功",
        (res.get("backup") or {}).get("ok") is True, str(res.get("backup"))[:160])
    add("responder: 已派发告警事件", len(fake_disp.events) == 1
        and (res.get("alert") or {}).get("sent") is True)
    add("responder: 摘要与 manifest 落盘",
        (vault2.case_dir("IR-resp-1") / "response_summary.json").is_file()
        and vault2.manifest_path("IR-resp-1").is_file())

    res2 = resp.handle("IR-resp-2", alert="疑似", verdict="unclear", severity="LOW")
    add("responder: unclear 不自动备份", res2["ok"] and res2.get("backup") is None,
        str(res2.get("backup")))

    resp_off = IncidentResponder(vault=vault2, cfg=ResponderConfig(enabled=False), root=tmp)
    add("responder: 关闭时跳过", resp_off.handle("x", verdict="attack").get("skipped") is True)

    passed = sum(1 for _, ok, _ in checks if ok)
    failed = len(checks) - passed
    return {"passed": passed, "failed": failed, "total": len(checks),
            "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks]}
