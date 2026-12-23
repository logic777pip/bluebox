#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/smoke_wiring.py — 端到端接线冒烟（不依赖模型/外网/邮件服务器）。

用 stub 后端 + 一段强制「判定为攻击」的回答，验证企业级接线：
  policy 情报源过滤 → 本地判定 → 准入闸门 → PDCERF 动作层 → 严重度 →
  邮件告警派发（dry-run）→ 事件响应（证据库 / 样本 / 备份计划）整条链路。

用法：
    python tools/smoke_wiring.py [--config agent/config.yaml] [--json] [--out file]
退出码：0 = 关键环节全部打通；1 = 有环节缺失。
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.agent import BlueTeamAgent  # noqa: E402

ALERT = ("EDR 告警：fin-ws-07（192.0.2.17）检测到 powershell.exe 编码命令外连 "
         "203.0.113.9:443，疑似 Cobalt Strike C2 回连")
FAKE_ATTACK_ANSWER = (
    "【研判结论】判定为攻击。\n\n"
    "【证据与推理】\n"
    "1. 本案观测：fin-ws-07 上 powershell.exe 以编码命令外连 203.0.113.9:443。\n"
    "2. 该进程行为与正常业务不符，且目标不在登记资产清单。\n\n"
    "【建议动作】\n"
    + json.dumps({"action": "query_logs",
                  "args": {"host_id": "fin-ws-07", "query": "powershell outbound 203.0.113.9"},
                  "irreversible": False, "rationale": "先取日志固定证据"}, ensure_ascii=False)
)


def run_smoke(config: Optional[str] = None) -> Dict[str, Any]:
    ts = time.strftime("%Y%m%d-%H%M%S")
    case_id = f"IR-smoke-{ts}"
    agent = BlueTeamAgent(Path(config) if config else None)
    # 强制返回「攻击」结论（stub 原本只给「需取证确认」）
    agent.backend.generate = lambda system, user, max_new_tokens=512: FAKE_ATTACK_ANSWER  # type: ignore[method-assign]

    resp = agent.ask(ALERT, case_id=case_id)
    checks: List[Dict[str, Any]] = []

    def add(name: str, ok: bool, detail: Any = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail)[:200]})

    add("本地判定为攻击", resp.verdict == "attack", resp.verdict)
    add("严重度已计算", resp.severity in ("MEDIUM", "HIGH"), resp.severity)
    add("动作解析非空", resp.parsed_action_count >= 1, resp.parsed_action_count)
    add("动作执行层已接线", bool(resp.action_results) or bool(resp.case), resp.case.get("phase"))
    add("告警邮件已派发（dry-run 视为成功）",
        bool(resp.alert_result) and (bool(resp.alert_result.get("ok"))
                                     or resp.alert_result.get("skipped") is True
                                     or resp.alert_result.get("dry_run") is True),
        json.dumps(resp.alert_result, ensure_ascii=False)[:180])
    inc = resp.incident or {}
    add("事件响应已触发", bool(inc.get("ok")) and bool(inc.get("case_id")), str(inc.get("error") or inc.get("case_id")))
    add("证据库已落盘（≥3 条）", int(inc.get("entries") or 0) >= 3, inc.get("entries"))
    manifest = inc.get("manifest")
    add("manifest.json 存在", bool(manifest) and Path(str(manifest)).is_file(), manifest)
    backup = inc.get("backup") or {}
    add("备份记录已生成（计划或执行）", bool(backup) and ("strategy" in backup),
        json.dumps({k: backup.get(k) for k in ("strategy", "dry_run", "ok")}, ensure_ascii=False))
    add("白名单策略已加载", bool(agent.policy), bool(agent.policy))

    passed = sum(1 for c in checks if c["ok"])
    return {"case_id": case_id, "passed": passed, "failed": len(checks) - passed,
            "verdict": resp.verdict, "severity": resp.severity,
            "escalated": resp.escalated, "online_model": resp.online_model,
            "alert_result": resp.alert_result, "incident": {
                k: inc.get(k) for k in ("case_id", "ok", "entries", "evidence_dir",
                                        "samples", "manifest")},
            "backup": backup, "checks": checks}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="企业级接线端到端冒烟")
    ap.add_argument("--config", default=None)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)
    res = run_smoke(args.config)
    text = json.dumps(res, ensure_ascii=False, indent=2, default=str)
    if args.out:
        p = Path(args.out)
        if not p.is_absolute():
            p = PROJECT_ROOT / p
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    if args.json or args.out:
        print(text)
    else:
        for c in res["checks"]:
            print(f"[{'PASS' if c['ok'] else 'FAIL'}] {c['name']}  {c['detail']}")
        print(f"\n通过 {res['passed']} / 失败 {res['failed']}")
    return 0 if res["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
