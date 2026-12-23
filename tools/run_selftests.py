#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/run_selftests.py — 一口气跑完所有模块自检并汇总（供 start.bat 调用）。

    python tools/run_selftests.py            # 跑全部
    python tools/run_selftests.py --quiet    # 只打印汇总表

每个 `python -m <pkg>.cli selftest --json --out logs/<pkg>_selftest.json`
的结果落盘后，再用 `tools/selftest_summary.py` 汇总；另外几个只返回退出码的
独立脚本（net_sensor / proc_watch / confidence / smoke_host_defense …）单独列一行。
返回码：0 = 全部通过；1 = 有失败。
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parents[1]

# 走 `-m <pkg>.cli selftest --json --out ...` 的模块
PACKAGES = ["ids", "memscan", "firewall", "p2p", "soceng", "actions",
            "incident", "integration", "lowlevel", "mesh", "notify"]

# 独立脚本（只判退出码）
SCRIPTS: List[Tuple[str, List[str]]] = [
    ("win_compat", ["security/win_compat.py", "--selftest", "--json",
                    "--out", "logs/win_compat_selftest.json"]),
    ("enterprise_policy", ["security/enterprise_policy.py", "--selftest", "--json"]),
    ("confidence", ["security/confidence.py", "--selftest"]),
    ("net_sensor", ["tools/net_sensor.py", "--selftest"]),
    ("proc_watch", ["tools/proc_watch.py"]),
    ("smoke_wiring", ["tools/smoke_wiring.py", "--json", "--out", "logs/smoke_wiring.json"]),
    ("smoke_host_defense", ["tools/smoke_host_defense.py"]),
    ("daemon", ["tools/daemon.py", "selftest"]),
    ("models", ["-m", "agent.models", "selftest"]),
    # gui/server.py --selftest 会先跑 gui.core 自检，再起临时端口的 HTTP 自检
    ("gui", ["gui/server.py", "--selftest"]),
]


def main(argv: List[str] | None = None) -> int:
    try:                                   # GBK 控制台/管道会因非 GBK 字符报错
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass
    ap = argparse.ArgumentParser(description="跑全量自检并汇总")
    ap.add_argument("--quiet", action="store_true", help="不打印每个自检的原始输出")
    args = ap.parse_args(argv)
    logs = ROOT / "logs"
    logs.mkdir(parents=True, exist_ok=True)

    print("=" * 72)
    print(f" 工作目录: {ROOT}")
    print(f" Python  : {sys.version.split()[0]}  ({sys.executable})")
    print("=" * 72)

    pkg_fail = 0
    for m in PACKAGES:
        out_path = logs / f"{m}_selftest.json"
        if out_path.exists():
            out_path.unlink()
        cmd = [sys.executable, "-m", f"{m}.cli", "selftest", "--json", "--out", str(out_path)]
        p = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        ok = p.returncode == 0
        pkg_fail += 0 if ok else 1
        print(f"  [{'PASS' if ok else 'FAIL'}] {m}")
        if not ok and not args.quiet:
            tail = (p.stdout + p.stderr).strip().splitlines()[-8:]
            for line in tail:
                print(f"         {line}")

    script_fail = 0
    for name, argv2 in SCRIPTS:
        # argv[0] 为 "-m" 时表示模块式调用（如 -m agent.models selftest）
        if argv2[0] != "-m" and not (ROOT / argv2[0]).exists():
            print(f"  [SKIP] {name}（缺少 {argv2[0]}）")
            continue
        p = subprocess.run([sys.executable, *argv2], cwd=str(ROOT), capture_output=True,
                           text=True, encoding="utf-8", errors="replace")
        ok = p.returncode == 0
        script_fail += 0 if ok else 1
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
        if not ok and not args.quiet:
            tail = (p.stdout + p.stderr).strip().splitlines()[-8:]
            for line in tail:
                print(f"         {line}")

    # 汇总（读 logs/*_selftest.json）
    summary = subprocess.run([sys.executable, "tools/selftest_summary.py"], cwd=str(ROOT),
                             capture_output=True, text=True, encoding="utf-8", errors="replace")
    print()
    print(summary.stdout.rstrip())

    total_fail = pkg_fail + script_fail
    print()
    print(f"包级失败 {pkg_fail} 个，脚本级失败 {script_fail} 个 → " +
          ("全部通过" if total_fail == 0 else "有失败"))
    return 0 if total_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
