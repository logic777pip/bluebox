#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/deploy.py — 一键部署：环境检查 → 依赖 → 本机工具发现 → （可选）后台启动。

    python tools/deploy.py                 # 只检查（不装包、不改系统）
    python tools/deploy.py --install       # 缺依赖时 pip install -r requirements.txt
    python tools/deploy.py --discover      # 额外跑 integration discover（工具清单）
    python tools/deploy.py --start         # 部署完成后 daemon start（后台全模块）
    python tools/deploy.py --json

设计原则：**缺什么说什么，不假装装过**。
  * Python < 3.10 → 直接失败（提示）；
  * 依赖分两类：标准库（必需）、third-party（requirements.txt 里的 yaml/numpy/psutil）；
  * 工具发现只“看”不装：把发现的 netsh/tshark/taskkill/KAPE 等写进 logs/deploy_report.json。
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
LOGS = ROOT / "logs"
REPORT = LOGS / "deploy_report.json"

MODULES = ["ids", "memscan", "firewall", "p2p", "soceng", "actions", "security",
           "incident", "integration", "lowlevel", "mesh", "notify", "agent", "rag"]
# requirements.txt 里的第三方包（import 名）
THIRD_PARTY = {
    "yaml": "PyYAML",
    "numpy": "numpy",
    "psutil": "psutil",
}


def _run(argv: List[str], timeout: float = 600.0) -> Tuple[int, str]:
    try:
        p = subprocess.run(argv, cwd=str(ROOT), capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except Exception as exc:  # noqa: BLE001
        return 1, f"{type(exc).__name__}: {exc}"


def check_python() -> Dict[str, Any]:
    v = sys.version_info
    return {"exe": sys.executable, "version": f"{v.major}.{v.minor}.{v.micro}",
            "ok": (v.major, v.minor) >= (3, 10)}


def check_modules() -> Dict[str, Any]:
    missing = [m for m in MODULES if not (ROOT / m / "__init__.py").exists()]
    return {"checked": len(MODULES), "missing": missing, "ok": not missing}


def check_deps() -> List[Dict[str, Any]]:
    out = []
    for mod, pkg in THIRD_PARTY.items():
        out.append({"import": mod, "package": pkg,
                    "present": importlib.util.find_spec(mod) is not None})
    return out


def do_install() -> Tuple[int, str]:
    py = sys.executable
    req = ROOT / "requirements.txt"
    if not req.exists():
        return 1, "requirements.txt 不存在"
    return _run([py, "-m", "pip", "install", "--disable-pip-version-check", "-r", str(req)],
                timeout=1800.0)


def do_discover(wire: bool = False) -> Dict[str, Any]:
    """发现本机安全工具；wire=True 时把发现结果写进 actions/config.yaml（带 .bak 备份）。"""
    argv = [sys.executable, "-m", "integration.cli", "discover",
            "--json", "--out", str(LOGS / "security_tools_inventory.json")]
    if wire:
        argv += ["--apply", "--write"]
    code, out = _run(argv, 600.0)
    data: Any = None
    try:
        data = json.loads(Path(LOGS / "security_tools_inventory.json").read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        pass
    tools: List[str] = []
    if isinstance(data, dict):
        for key in ("found", "tools", "items"):
            v = data.get(key)
            if isinstance(v, list):
                tools = [str((x.get("name") if isinstance(x, dict) else x)) for x in v]
                break
        if not tools and isinstance(data.get("inventory"), list):
            tools = [str((x.get("name") if isinstance(x, dict) else x))
                     for x in data["inventory"]]
    return {"exit": code, "count": len(tools), "tools": tools[:40], "raw_tail": out[-400:]}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="一键部署")
    ap.add_argument("--install", action="store_true", help="缺依赖时 pip install -r requirements.txt")
    ap.add_argument("--discover", action="store_true", help="跑 integration discover 发现本机安全工具")
    ap.add_argument("--wire", action="store_true",
                    help="把发现到的工具写进 actions/config.yaml（带 .bak 备份）")
    ap.add_argument("--start", action="store_true", help="部署后 daemon start（后台全模块）")
    ap.add_argument("--profile", default="normal", choices=["light", "normal", "full"])
    ap.add_argument("--open", action="store_true", help="配合 --start：自动打开 GUI 控制台")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    report: Dict[str, Any] = {"when": time.strftime("%Y-%m-%d %H:%M:%S")}
    lines: List[str] = []

    def say(msg: str) -> None:
        lines.append(msg)
        if not args.json:
            print(msg, flush=True)

    say("=== 一键部署 ===")
    py = check_python()
    report["python"] = py
    say(f"[{'OK' if py['ok'] else 'NG'}] Python {py['version']}  ({py['exe']})")
    if not py["ok"]:
        say("[X] 需要 Python 3.10+")
        return 1

    mods = check_modules()
    report["modules"] = mods
    say(f"[{'OK' if mods['ok'] else 'NG'}] 模块文件 {mods['checked']} 个"
        + ("" if mods["ok"] else f"，缺：{mods['missing']}"))

    deps = check_deps()
    report["deps"] = deps
    missing = [d["package"] for d in deps if not d["present"]]
    if missing:
        say(f"[NG] 第三方依赖缺失：{missing}")
        if args.install:
            say("     pip install -r requirements.txt ...")
            code, out = do_install()
            report["install"] = {"exit": code, "tail": out[-600:]}
            say(f"[{'OK' if code == 0 else 'NG'}] pip install exit={code}")
            if code != 0:
                say("     " + out.splitlines()[-1][:200] if out else "")
            deps = check_deps()
            report["deps"] = deps
            missing = [d["package"] for d in deps if not d["present"]]
        if missing:
            say(f"[i] 仍缺：{missing}（核心模块都是标准库，缺这些只影响可选功能）")
    else:
        say("[OK] 第三方依赖齐全（yaml/numpy/psutil）")

    if args.discover or args.wire:
        disc = do_discover(wire=args.wire)
        report["discover"] = disc
        say(f"[{'OK' if disc['exit'] == 0 else 'NG'}] 工具发现：{disc['count']} 个"
            f" → logs/security_tools_inventory.json"
            + ("（已写入 actions/config.yaml，备份 .bak）" if args.wire else ""))
        if disc["tools"]:
            say("     样例：" + ", ".join(disc["tools"][:12]))
    else:
        say("[--] 跳过工具发现（加 --discover 运行）")

    LOGS.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    say(f"[i] 报告已写入 {REPORT.relative_to(ROOT)}")

    if args.start:
        cmd = [sys.executable, "tools/daemon.py", "start", "--profile", args.profile]
        if args.open:
            cmd.append("--open")
        say("=== 后台启动全部模块 ===")
        code, out = _run(cmd, 120.0)
        say(out or f"(exit={code})")
        report["daemon_start"] = {"exit": code, "out": out[-1200:]}
        REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
