#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""memscan/selftest.py — 内存扫描自检。

覆盖：规则加载/编译（ASCII + UTF-16LE + regex）、真实子进程内存命中（Windows）、
不可访问 pid 的优雅失败、外部工具探测/命令构造/dry-run、调度器（间隔/随机/外部频率）。
"""

from __future__ import annotations

import random
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

from memscan.external import (
    build_volatility_command,
    build_winpmem_command,
    capture_full_memory,
    detect_memory_tools,
)
from memscan.scheduler import MemoryScanScheduler, ScheduleConfig, next_delay
from memscan.winmem import (
    DIAGNOSTIC_RULES,
    compile_rules,
    find_hits,
    load_rules,
    scan_process,
    scan_system,
)

__all__ = ["run_selftest"]


def run_selftest() -> Dict[str, Any]:
    checks: List[Tuple[str, bool, str]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))

    # ---- 规则与匹配（纯函数） ---- #
    rules = load_rules()
    add("规则加载：≥5 条", len(rules) >= 5, f"{len(rules)} 条")
    add("规则包含 mimikatz 规则", any(r["id"] == "mimikatz-krbtgt" for r in rules))
    compiled = compile_rules(rules)
    h1 = find_hits(b"xxxx sekurlsa::logonpasswords yyyy", compiled)
    add("匹配：ASCII 命中 mimikatz-krbtgt",
        any(h["rule"] == "mimikatz-krbtgt" for h in h1), str(h1))
    h2 = find_hits(b"\x00" + "sekurlsa::".encode("utf-16le") + b"\x00", compiled)
    add("匹配：UTF-16LE 命中", any(h["rule"] == "mimikatz-krbtgt" for h in h2), str(h2))
    h3 = find_hits(b"open meterpreter session", compiled)
    add("匹配：meterpreter 命中", any(h["rule"] == "meterpreter" for h in h3), str(h3))
    h4 = find_hits(b"harmless traffic here", compiled)
    add("匹配：无关数据无命中", h4 == [], str(h4))
    re_rules = compile_rules([{"id": "re-ps", "type": "regex",
                               "patterns": ["Invoke-[A-Za-z]+"], "severity": "LOW"}])
    h5 = find_hits(b"run Invoke-Shellcode now", re_rules)
    add("匹配：正则规则命中", any(h["rule"] == "re-ps" for h in h5), str(h5))

    # ---- 结构启发式（通用，不依赖任何样本字符串） ---- #
    import struct  # noqa: PLC0415
    from memscan import heuristics as _heur  # noqa: PLC0415
    pe_buf = bytearray(0x100)
    pe_buf[0:2] = b"MZ"
    struct.pack_into("<I", pe_buf, 0x3C, 0x80)
    pe_buf[0x80:0x84] = b"PE\x00\x00"
    hh = _heur.scan_buffer(bytes(pe_buf))
    add("启发式：私有内存 PE 镜像命中",
        any(x["rule"] == "mem_private_pe_image" for x in hh), str(hh))
    hh2 = _heur.scan_buffer(b"....BSJB....")
    add("启发式：.NET 元数据签名命中",
        any(x["rule"] == "mem_dotnet_metadata" for x in hh2), str(hh2))
    hh3 = _heur.scan_buffer(b"nothing here MZ but no PE header at all")
    add("启发式：伪 MZ 文本不误报",
        not any(x["rule"] == "mem_private_pe_image" for x in hh3), str(hh3))

    # ---- 真实进程内存扫描 ---- #
    if sys.platform == "win32":
        tmp = Path(tempfile.mkdtemp(prefix="bt-memscan-"))
        script = tmp / "marker_child.py"
        # 注意：venv 的 Scripts\\python.exe 在 Windows 上是转发器，会再 spawn 真正的解释器，
        # 所以要比子进程自己打印的 os.getpid() 取真实目标 pid。
        script.write_text(
            "import os, time\n"
            "marker = 'EICAR-MEMSCAN-TEST-STRING'\n"
            "print('ready', os.getpid(), flush=True)\n"
            "time.sleep(60)\n", encoding="utf-8")
        child = None
        try:
            child = subprocess.Popen([sys.executable, str(script)],
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     text=True)
            line = child.stdout.readline().split()
            target_pid = int(line[1]) if len(line) > 1 and line[1].isdigit() else child.pid
            r = scan_process(target_pid, DIAGNOSTIC_RULES, detect_rwx=False)
            add("真实扫描：子进程内存命中标记串",
                any(f["rule"] == "selftest-marker" for f in r.get("findings") or []),
                f"pid={target_pid} scanned={r.get('scanned_bytes')} findings={r.get('findings')}")
            add("真实扫描：确实读到了字节", int(r.get("scanned_bytes") or 0) > 0,
                str(r.get("scanned_bytes")))
        except Exception as exc:  # noqa: BLE001
            add("真实扫描：子进程内存命中标记串", False, f"{type(exc).__name__}: {exc}")
        finally:
            if child is not None:
                try:
                    child.terminate()
                    child.wait(timeout=5)
                except Exception:  # noqa: BLE001
                    pass
        dead = scan_process(0x7FFFFFF0, DIAGNOSTIC_RULES)
        add("不可访问 pid：不抛异常且跳过", bool(dead.get("skipped") or dead.get("error")),
            str(dead.get("error")))
    else:
        add("真实扫描：非 Windows 跳过（记通过）", True, "non-windows")

    # ---- OS 适配信息（Win10/Win11） ---- #
    sysres = scan_system(load_rules(), pids=[])
    add("扫描结果带 OS 信息块", isinstance(sysres.get("os"), dict)
        and bool(sysres["os"].get("friendly_name")), str(sysres.get("os"))[:160])

    # ---- 外部工具 ---- #
    tools = detect_memory_tools(which_fn=lambda n: r"C:\fake\bin\winpmem.exe"
                                if n == "winpmem.exe" else None)
    add("外部工具：探测到 winpmem", tools["winpmem"]["available"]
        and tools["winpmem"]["path"].endswith("winpmem.exe"), str(tools["winpmem"]))
    add("外部工具：volatility 未安装则不可用", tools["volatility"]["available"] is False,
        str(tools["volatility"]))
    c1 = build_winpmem_command(r"C:\t\winpmem.exe", r"C:\out\mem.raw")
    add("命令：winpmem 构造", c1 == [r"C:\t\winpmem.exe", r"C:\out\mem.raw"], str(c1))
    c2 = build_volatility_command(r"C:\t\vol.py", r"C:\out\mem.raw")
    add("命令：volatility 构造", c2[:2] == [r"C:\t\vol.py", "-f"] and c2[-1] == "windows.pslist",
        str(c2))

    tmp2 = Path(tempfile.mkdtemp(prefix="bt-memext-"))
    fake_tool = tmp2 / "winpmem.exe"
    fake_tool.write_bytes(b"MZ fake")
    cap = capture_full_memory(tmp2 / "dump.raw", tool_path=fake_tool, dry_run=True,
                              require_admin=False)
    add("抓取：dry-run 成功且不生成本地文件",
        cap["ok"] is True and cap["dry_run"] is True and not (tmp2 / "dump.raw").exists()
        and cap["command"][0] == str(fake_tool), str(cap))
    cap_bad = capture_full_memory(tmp2 / "dump.raw", tool_path=tmp2 / "nope.exe",
                                  dry_run=True, require_admin=False)
    add("抓取：工具路径不存在 → 明确失败", cap_bad["ok"] is False and bool(cap_bad["error"]),
        str(cap_bad.get("error")))

    # ---- 调度器 ---- #
    c_int = ScheduleConfig(mode="interval", interval_seconds=3600, jitter_seconds=0)
    add("调度：interval 无抖动 = 固定间隔",
        next_delay(c_int, random.Random(1)) == 3600.0)
    c_rnd = ScheduleConfig(mode="random", random_min_seconds=900, random_max_seconds=7200)
    rng = random.Random(42)
    vals = [next_delay(c_rnd, rng) for _ in range(50)]
    add("调度：random 落在 [min,max] 且非恒定",
        all(900.0 <= v <= 7200.0 for v in vals) and len(set(vals)) > 10,
        f"min={min(vals):.0f} max={max(vals):.0f}")
    calls: List[bool] = []
    sch = MemoryScanScheduler(ScheduleConfig(mode="interval", interval_seconds=10, jitter_seconds=0,
                                             external_every=2),
                              lambda ext: calls.append(ext), rng=random.Random(0))
    for _ in range(3):
        sch.tick()
    add("调度：external_every=2 → [F,T,F]", calls == [False, True, False], str(calls))

    ticks: List[int] = []
    fake_clock = [0.0]

    def clock_fn() -> float:
        fake_clock[0] += 100000.0
        return fake_clock[0]

    sch2 = MemoryScanScheduler(ScheduleConfig(mode="interval", interval_seconds=10,
                                              jitter_seconds=0),
                               lambda ext: ticks.append(1), rng=random.Random(0),
                               sleep_fn=lambda s: None, clock_fn=clock_fn)
    sch2.run_forever(max_iterations=2)
    add("调度：run_forever 按次数收敛", len(ticks) == 2 and sch2.runs == 2, str(len(ticks)))

    passed = sum(1 for _, ok, _ in checks if ok)
    failed = len(checks) - passed
    return {"passed": passed, "failed": failed, "total": len(checks),
            "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks]}
