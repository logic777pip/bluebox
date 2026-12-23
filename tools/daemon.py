#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/daemon.py — 后台常驻守护（IDS / 连接监控 / P2P / GUI 控制台）。

为什么需要它：`start.bat` 里的前台任务一关窗口就没了。这里把四个常驻组件
各自起成**独立后台进程**（无黑框、输出进日志、pid 落盘），并提供启停/状态/开机自启。

    python tools/daemon.py start                     # 启动全部（ids,monitor,p2p,gui）
    python tools/daemon.py start --components gui    # 只起某一个
    python tools/daemon.py start --llm               # net_sensor 额外调用本地模型研判
    python tools/daemon.py status [--json]
    python tools/daemon.py stop  [--components gui]
    python tools/daemon.py restart
    python tools/daemon.py autostart install|status|remove
    python tools/daemon.py selftest

约定：
  * 组件进程：`python <argv>`，`creationflags=CREATE_NO_WINDOW|CREATE_NEW_PROCESS_GROUP`（无窗口）；
    stdin=NUL，stdout/stderr → `logs/run/<name>.out`。
  * pid 文件：`logs/run/<name>.pid`（json：pid/started/argv/out）。
  * ⚠ Windows 上**绝不能用 os.kill(pid, 0) 探活**（CPython 会 TerminateProcess 直接杀进程）→
    用 kernel32 OpenProcess + GetExitCodeProcess(==259 STILL_ACTIVE)。
  * stop 用 `taskkill /F /T /PID`（net_sensor 会起 powershell 事件源 / llama-server 子进程，要连树一起收）。
  * GUI 的访问 URL（含一次性令牌）由 gui/server.py 写到 `logs/gui_runtime.json`，status 直接读它。
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
LOGS = ROOT / "logs"
RUN = LOGS / "run"
P2P_PORT = 8200
ALL = ["ids", "monitor", "p2p", "fw_expire", "gui", "memscan"]

# 性能档：不同场景启动不同组件（轻量 = 只监控 + 控制台；完全 = 再加内存定时扫描）
PROFILES: Dict[str, List[str]] = {
    "light": ["monitor", "gui"],
    "normal": ["ids", "monitor", "p2p", "fw_expire", "gui"],
    "full": ["ids", "monitor", "p2p", "fw_expire", "gui", "memscan"],
}
MONITOR_INTERVAL = {"light": 30, "normal": 15, "full": 15}
MAX_LOG_BYTES = 4 * 1024 * 1024      # 组件输出日志超过 4MB → 滚动成 .1（防坦）
# 资源预算：常驻组件总 RSS 超过这个值就在 status 里告警（不含 --llm 拉起的 llama-server）
RESOURCE_WARN_MB = 400.0


# --------------------------------------------------------------------------- #
# 进程小工具
# --------------------------------------------------------------------------- #
def _py() -> str:
    """用当前解释器（venv / 系统都行）。"""
    return sys.executable


def _hostname() -> str:
    return os.environ.get("COMPUTERNAME") or socket.gethostname() or "host"


def pid_path(name: str) -> Path:
    return RUN / f"{name}.pid"


def out_path(name: str) -> Path:
    return RUN / f"{name}.out"


def read_pid(name: str) -> Optional[Dict[str, Any]]:
    p = pid_path(name)
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def pid_alive(pid: int) -> bool:
    """跨平台探活（Windows 走 OpenProcess；POSIX 才可用 os.kill(pid, 0)）。"""
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes  # noqa: PLC0415
            from ctypes import wintypes  # noqa: PLC0415

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.restype = wintypes.HANDLE
            h = k32.OpenProcess(0x1000, False, int(pid))     # PROCESS_QUERY_LIMITED_INFORMATION
            if not h:
                # 5 = ACCESS_DENIED → 进程存在但我们无权查询
                return ctypes.get_last_error() == 5
            try:
                code = wintypes.DWORD()
                if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
                    return False
                return code.value == 259                      # STILL_ACTIVE
            finally:
                k32.CloseHandle(h)
        except Exception:  # noqa: BLE001
            return False
    try:
        os.kill(int(pid), 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


# --------------------------------------------------------------------------- #
# 组件定义
# --------------------------------------------------------------------------- #
def components(llm: bool = False, profile: str = "normal") -> Dict[str, List[str]]:
    py = _py()
    host = _hostname()
    interval = MONITOR_INTERVAL.get(profile, 15)
    mon = [py, "tools/net_sensor.py", "--loop", "--interval", str(interval), "--notify",
           "--log-file", str(LOGS / "net_sensor.log")]
    if profile == "light":
        # 事件源（powershell proc_watch）常驻 ~85MB → light 档关掉，退回纯轮询
        mon.append("--no-event-watch")
    if llm:
        mon.append("--llm")
    p2p = [py, "-m", "p2p.cli", "node", "--id", host, "--port", str(P2P_PORT),
           "--state", str(LOGS / f"p2p_{host}.json")]
    peers = ROOT / "peers.json"
    if peers.exists():
        p2p += ["--peers", str(peers)]
    return {
        "ids": [py, "-m", "ids.cli", "sniff", "--seconds", "0", "--block",
                "--out", str(LOGS / "ids_hits.jsonl")],
        "monitor": mon,
        "p2p": p2p,
        "fw_expire": [py, "-m", "firewall.cli", "expire", "--loop", "--interval", "60"],
        "gui": [py, "gui/server.py", "--read-only"],           # 托盘图标常驻（gui/tray.py）
        "memscan": [py, "-m", "memscan.cli", "schedule"],        # 需 memscan/config.yaml: schedule.enabled=true
    }


def _rotate(p: Path) -> None:
    """组件日志 > 4MB 就滚动成 .1（只留一份旧的）。"""
    try:
        if p.exists() and p.stat().st_size > MAX_LOG_BYTES:
            old = p.with_name(p.name + ".1")
            if old.exists():
                old.unlink()
            p.rename(old)
    except OSError:
        pass


def _set_low_priority(pid: int) -> bool:
    """把组件进程降到 BELOW_NORMAL —— 后台常驻不抢前台 CPU。"""
    if os.name != "nt":
        return False
    try:
        import ctypes  # noqa: PLC0415
        from ctypes import wintypes  # noqa: PLC0415

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        h = k32.OpenProcess(0x0200, False, int(pid))        # PROCESS_SET_INFORMATION
        if not h:
            return False
        try:
            return bool(k32.SetPriorityClass(h, 0x4000))    # BELOW_NORMAL_PRIORITY_CLASS
        finally:
            k32.CloseHandle(h)
    except Exception:  # noqa: BLE001
        return False


def _spawn(argv: List[str], out_file: Path) -> int:
    RUN.mkdir(parents=True, exist_ok=True)
    _rotate(out_file)
    fh = open(out_file, "ab")
    kw: Dict[str, Any] = {}
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    if os.name == "nt":
        # ⚠ 不能用 DETACHED_PROCESS：实测组件会被连带收掉（起来就退）。
        #    CREATE_NO_WINDOW 会多一个 conhost.exe（~8.6MB/个），但稳定；status 的进程树统计会把它算进去。
        kw["creationflags"] = 0x08000000 | 0x00000200   # CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
    try:
        p = subprocess.Popen(argv, cwd=str(ROOT), stdin=subprocess.DEVNULL,
                             stdout=fh, stderr=subprocess.STDOUT, close_fds=True,
                             env=env, **kw)
    finally:
        fh.close()
    _set_low_priority(int(p.pid))
    return int(p.pid)


def start_one(name: str, argv: Optional[List[str]] = None) -> Tuple[bool, str]:
    st = read_pid(name)
    if st and pid_alive(int(st.get("pid") or 0)):
        return False, f"{name}: 已在运行 pid={st['pid']}"
    if argv is None:
        argv = components().get(name)
    if not argv:
        return False, f"{name}: 未知组件（可选 {', '.join(ALL)}）"
    pid = _spawn(argv, out_path(name))
    pid_path(name).write_text(json.dumps({
        "name": name, "pid": pid, "started": time.time(), "argv": argv,
        "out": str(out_path(name)),
    }, ensure_ascii=False, indent=1), encoding="utf-8")
    return True, f"{name}: 已启动 pid={pid}  日志={out_path(name).relative_to(ROOT)}"


def stop_one(name: str) -> Tuple[bool, str]:
    st = read_pid(name)
    if not st:
        return False, f"{name}: 未在运行（无 pid 文件）"
    pid = int(st.get("pid") or 0)
    alive = pid_alive(pid)
    if alive:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)],
                           capture_output=True,
                           creationflags=0x08000000 if os.name == "nt" else 0)
        else:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
    try:
        pid_path(name).unlink()
    except OSError:
        pass
    if name == "gui":
        try:
            (LOGS / "gui_runtime.json").unlink()
        except OSError:
            pass
    return True, f"{name}: 已停止 pid={pid}{'' if alive else '（进程已不在）'}"


# --------------------------------------------------------------------------- #
# 状态
# --------------------------------------------------------------------------- #
def gui_url() -> str:
    """GUI 把带令牌的 URL 写在 logs/gui_runtime.json；只有当那个 pid 活着才算有效。"""
    p = LOGS / "gui_runtime.json"
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return ""
    if not pid_alive(int(d.get("pid") or 0)):
        return ""
    return str(d.get("url") or "")


def collect_status(names: Optional[List[str]] = None) -> Dict[str, Any]:
    now = time.time()
    comps: Dict[str, Any] = {}
    for name in (names or ALL):
        st = read_pid(name) or {}
        pid = int(st.get("pid") or 0)
        alive = pid_alive(pid) if pid else False
        started = float(st.get("started") or now)
        cpu, rss_self = proc_stats(pid, started) if alive else (0.0, 0.0)
        rss_tree, nproc = tree_stats(pid) if alive else (0.0, 0)
        comps[name] = {
            "pid": pid, "alive": alive,
            "uptime_s": int(now - started) if alive else 0,
            "cpu_pct": cpu, "rss_mb": rss_tree, "rss_self_mb": rss_self,
            "procs": nproc,
            "log": str(out_path(name).relative_to(ROOT)) if out_path(name).exists() else "",
            "argv": st.get("argv") or [],
        }
    total_rss = round(sum(c["rss_mb"] for c in comps.values() if c["alive"]), 1)
    return {"components": comps, "gui_url": gui_url(), "when": now,
            "total_rss_mb": total_rss, "rss_warn_mb": RESOURCE_WARN_MB}


def proc_stats(pid: int, started: float) -> Tuple[float, float]:
    """返回 (启动以来平均 CPU%, RSS MB)。Win 走 GetProcessTimes + GetProcessMemoryInfo。"""
    if os.name != "nt" or pid <= 0:
        return (0.0, 0.0)
    try:
        import ctypes  # noqa: PLC0415
        from ctypes import wintypes  # noqa: PLC0415

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        h = k32.OpenProcess(0x1000, False, int(pid))        # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return (0.0, 0.0)
        try:
            class _FT(ctypes.Structure):
                _fields_ = [("lo", wintypes.DWORD), ("hi", wintypes.DWORD)]

            def _secs(ft: "_FT") -> float:
                return ((ft.hi << 32) | ft.lo) / 1e7

            c, e, kt, ut = _FT(), _FT(), _FT(), _FT()
            cpu_pct = 0.0
            if k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e),
                                   ctypes.byref(kt), ctypes.byref(ut)):
                cpu_s = _secs(kt) + _secs(ut)
                uptime = max(1.0, time.time() - started) if started else 1.0
                cpu_pct = cpu_s / uptime * 100.0

            class _PMC(ctypes.Structure):
                _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                            ("PeakWorkingSetSize", ctypes.c_size_t),
                            ("WorkingSetSize", ctypes.c_size_t),
                            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                            ("PagefileUsage", ctypes.c_size_t),
                            ("PeakPagefileUsage", ctypes.c_size_t)]

            pmc = _PMC()
            pmc.cb = ctypes.sizeof(_PMC)
            rss_mb = 0.0
            psapi = ctypes.WinDLL("psapi")
            if psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                rss_mb = pmc.WorkingSetSize / (1024 * 1024)
            return (round(cpu_pct, 1), round(rss_mb, 1))
        finally:
            k32.CloseHandle(h)
    except Exception:  # noqa: BLE001
        return (0.0, 0.0)


def _proc_pairs() -> List[Tuple[int, int]]:
    """[(pid, ppid)]（Windows Toolhelp32；其他平台返回空）。"""
    if os.name != "nt":
        return []
    try:
        import ctypes  # noqa: PLC0415
        from ctypes import wintypes  # noqa: PLC0415

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                        ("th32ProcessID", wintypes.DWORD),
                        ("th32DefaultHeapID", ctypes.c_void_p),
                        ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                        ("th32ParentProcessID", wintypes.DWORD),
                        ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD),
                        ("szExeFile", ctypes.c_wchar * 260)]

        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)      # TH32CS_SNAPPROCESS
        if not snap or snap == wintypes.HANDLE(-1).value:
            return []
        out: List[Tuple[int, int]] = []
        try:
            pe = PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            if k32.Process32FirstW(snap, ctypes.byref(pe)):
                while True:
                    out.append((int(pe.th32ProcessID), int(pe.th32ParentProcessID)))
                    if not k32.Process32NextW(snap, ctypes.byref(pe)):
                        break
        finally:
            k32.CloseHandle(snap)
        return out
    except Exception:  # noqa: BLE001
        return []


def tree_stats(pid: int) -> Tuple[float, int]:
    """(含子孙进程的内存合计 MB, 进程数)。venv 转发器 + 真解释器 都会被算进来。"""
    if pid <= 0:
        return (0.0, 0)
    if os.name != "nt":
        return (proc_stats(pid, 0.0)[1], 1)
    kids: Dict[int, List[int]] = {}
    for p, pp in _proc_pairs():
        kids.setdefault(pp, []).append(p)
    seen: set = set()
    stack = [pid]
    total = 0.0
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        total += proc_stats(cur, 0.0)[1]
        stack.extend(kids.get(cur, []))
    return (round(total, 1), len(seen))


def _tail_line(p: Path, limit: int = 4096) -> str:
    """取日志文件最后一条非空行（用于解释组件为何退出）。"""
    try:
        with open(p, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - limit))
            text = fh.read().decode("utf-8", "replace")
    except OSError:
        return ""
    for line in reversed(text.splitlines()):
        if line.strip():
            return line.strip()[:160]
    return ""


def print_status(st: Dict[str, Any]) -> None:
    print("组件      状态      pid       已运行    CPU%   内存MB  进程数  日志")
    for name, c in st["components"].items():
        if c["alive"]:
            up = int(c["uptime_s"])
            human = f"{up // 3600:02d}:{(up % 3600) // 60:02d}:{up % 60:02d}"
            state, pid, log = "运行中", str(c["pid"]), c["log"]
            cpu, rss = f"{c.get('cpu_pct', 0):.1f}", f"{c.get('rss_mb', 0):.0f}"
            nproc = str(c.get("procs", 1))
        elif c["pid"]:
            state, pid, log = "已退出", str(c["pid"]), c["log"]
            human = cpu = rss = nproc = "-"
        else:
            state, pid, log = "未启动", "-", "-"
            human = cpu = rss = nproc = "-"
        print(f"{name:<10}{state:<9} {pid:<10} {human:<9} {cpu:>5}  {rss:>6}  {nproc:>5}   {log}")
    for name, c in st["components"].items():
        if (not c["alive"]) and c["pid"] and c["log"]:
            tail = _tail_line(ROOT / c["log"])
            if tail:
                print(f"  {name} 退出原因（日志末行）：{tail}")
    total = float(st.get("total_rss_mb") or 0)
    warn = float(st.get("rss_warn_mb") or RESOURCE_WARN_MB)
    print(f"\n常驻内存合计：{total:.0f} MB"
          + (f"  [!] 超过预算 {warn:.0f} MB → 建议 `stop` 后改用 --profile light" if total > warn
             else f"（预算 {warn:.0f} MB，正常）"))
    if st.get("gui_url"):
        print(f"GUI 控制台：{st['gui_url']}")
    else:
        print("GUI 控制台：未运行（python tools\\daemon.py start --components gui）")


# --------------------------------------------------------------------------- #
# 开机自启（登录时自动 daemon start）
# --------------------------------------------------------------------------- #
def autostart(action: str) -> int:
    """开机自启 = 往用户「启动」文件夹写一个 .cmd（无需管理员；schtasks /Create 会 Access denied）。"""
    startup = Path(os.environ.get("APPDATA", str(Path.home() / "AppData/Roaming"))) \
        / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    link = startup / "BlueTeamAgentDaemon.cmd"
    if action == "install":
        RUN.mkdir(parents=True, exist_ok=True)
        startup.mkdir(parents=True, exist_ok=True)
        pyw = Path(_py()).with_name("pythonw.exe")
        exe = str(pyw if pyw.exists() else Path(_py()))
        link.write_text(
            "@echo off\r\n"
            f'cd /d "{ROOT}"\r\n'
            f'"{exe}" "{ROOT / "tools" / "daemon.py"}" start > nul 2>&1\r\n',
            encoding="ascii")
        print(f"已登记登录自启：{link}")
        print("（每次登录会自动后台启动 ids / monitor / p2p / gui；用 autostart remove 撤销）")
        return 0
    if action == "remove":
        if link.exists():
            link.unlink()
            print(f"已移除登录自启：{link}")
        else:
            print(f"未登记（没有 {link.name}）")
        return 0
    if link.exists():
        print(f"已登记登录自启：{link}")
        print(link.read_text(encoding="ascii", errors="replace").strip())
    else:
        print(f"未登记开机自启（没有 {link}；用 autostart install 登记）")
    return 0


# --------------------------------------------------------------------------- #
# 自检
# --------------------------------------------------------------------------- #
def selftest() -> int:
    ok = total = 0

    def chk(name: str, cond: bool, detail: str = "") -> None:
        nonlocal ok, total
        total += 1
        ok += bool(cond)
        print(f"  [{'ok  ' if cond else 'FAIL'}] {name}{'' if cond else '  ' + str(detail)}")

    print("=== daemon 自检 ===")
    if read_pid("_selftest"):                 # 上一次自检异常中断留下的残渣，先清掉
        stop_one("_selftest")
        time.sleep(0.3)
    dummy = [sys.executable, "-c", "import time; time.sleep(60)"]
    chk("pid_alive(自身) = True", pid_alive(os.getpid()))
    chk("pid_alive(不存在) = False", not pid_alive(999999))

    ok1, msg1 = start_one("_selftest", dummy)
    chk("start_one 启动成功", ok1 and read_pid("_selftest") is not None, msg1)
    st = read_pid("_selftest") or {}
    chk("pid 落盘且进程存活", bool(st.get("pid")) and pid_alive(int(st["pid"])), str(st))
    ok2, msg2 = start_one("_selftest", dummy)
    chk("重复启动会识别「已在运行」", (not ok2) and "已在运行" in msg2, msg2)
    s = collect_status(["_selftest"])
    chk("collect_status 显示存活",
        bool(s["components"]["_selftest"]["alive"]), str(s["components"]["_selftest"]))
    ok3, msg3 = stop_one("_selftest")
    chk("stop_one 成功且 pid 文件删除", ok3 and read_pid("_selftest") is None, msg3)
    time.sleep(0.6)
    chk("停止后进程不再存活", not pid_alive(int(st.get("pid") or 0)))
    chk("stop_one 停止后再停返回未在运行", stop_one("_selftest")[0] is False)
    chk("未知组件不会崩", start_one("_nope", [])[0] is False)
    comps_light = components(profile="light")
    comps_norm = components(profile="normal")
    chk("light 档：monitor 关事件源（省 ~85MB）",
        "--no-event-watch" in comps_light["monitor"]
        and "--no-event-watch" not in comps_norm["monitor"])
    chk("normal 档包含 ids/monitor/p2p/fw_expire/gui",
        set(PROFILES["normal"]) == {"ids", "monitor", "p2p", "fw_expire", "gui"},
        str(PROFILES["normal"]))
    chk("full 档额外含 memscan", "memscan" in PROFILES["full"])

    print(f"  {ok}/{total} 通过")
    return 0 if ok == total else 1


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _memscan_enabled() -> bool:
    """读 memscan/config.yaml 的 schedule.enabled（没 yaml 库就退化成正则式查找）。"""
    p = ROOT / "memscan" / "config.yaml"
    try:
        text = p.read_text(encoding="utf-8")
    except OSError:
        return False
    try:
        import yaml  # noqa: PLC0415
        cfg = yaml.safe_load(text) or {}
        return bool((cfg.get("schedule") or {}).get("enabled"))
    except Exception:  # noqa: BLE001
        return "\nschedule:" in text.replace("\r\n", "\n") and "enabled: true" in text


def _pick(spec: Optional[str], profile: str = "normal") -> List[str]:
    if not spec or spec == "all":
        return list(PROFILES.get(profile, PROFILES["normal"]))
    names = [x.strip() for x in spec.split(",") if x.strip()]
    bad = [n for n in names if n not in ALL]
    if bad:
        raise SystemExit(f"未知组件：{bad}（可选：{', '.join(ALL)}）")
    return names


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python tools/daemon.py", description="后台常驻守护")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("start", help="后台启动组件")
    p.add_argument("--components", default="all")
    p.add_argument("--profile", default="normal", choices=list(PROFILES),
                   help="性能档：light(仅监控+GUI) / normal(默认) / full(+memscan)")
    p.add_argument("--llm", action="store_true", help="net_sensor 调用本地模型研判（吃显存，默认关）")
    p.add_argument("--open", action="store_true", help="启动后自动打开 GUI 控制台")

    p = sub.add_parser("stop", help="停止组件")
    p.add_argument("--components", default="all")

    p = sub.add_parser("restart", help="重启组件")
    p.add_argument("--components", default="all")
    p.add_argument("--profile", default="normal", choices=list(PROFILES))
    p.add_argument("--llm", action="store_true")

    p = sub.add_parser("status", help="查看状态")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("autostart", help="开机自启（登录时）")
    p.add_argument("action", choices=["install", "status", "remove"])

    sub.add_parser("selftest", help="自检")
    args = ap.parse_args(argv)

    if args.cmd == "selftest":
        return selftest()
    if args.cmd == "autostart":
        return autostart(args.action)
    if args.cmd == "status":
        st = collect_status()
        if args.json:
            print(json.dumps(st, ensure_ascii=False, indent=2))
        else:
            print_status(st)
        return 0
    if args.cmd in ("start", "restart"):
        profile = getattr(args, "profile", "normal") or "normal"
        names = _pick(args.components, profile)
        if args.cmd == "restart":
            for n in names:
                if read_pid(n):
                    print(stop_one(n)[1])
        comps = components(llm=bool(getattr(args, "llm", False)), profile=profile)
        bad = 0
        print(f"profile={profile}  组件={names}")
        print("资源提示：实测常驻内存 light≈90MB / normal≈255MB（含 net_sensor 的 PowerShell 事件源 ~85MB）；"
              "--llm 会再起 llama-server（~2GB 显存）。procs 均降为 BELOW_NORMAL 优先级。")
        for n in names:
            if n == "memscan" and not _memscan_enabled():
                print("memscan: 跳过（memscan/config.yaml 里 schedule.enabled=false；"
                      "设为 true 后才会定时扫描）")
                continue
            ok, msg = start_one(n, comps[n])
            print(msg)
            if not ok and "已在运行" not in msg:
                bad += 1
        if "gui" in names:
            url = ""
            for _ in range(40):          # 最多等 8s，等 gui 把 runtime.json 写出来
                url = gui_url()
                if url:
                    break
                time.sleep(0.2)
            print(f"GUI 控制台：{url}" if url else "GUI 控制台：启动中（稍后 `status` 查看地址）")
            if url and getattr(args, "open", False):
                try:
                    import webbrowser  # noqa: PLC0415
                    webbrowser.open(url)
                except Exception:  # noqa: BLE001
                    pass
        return 0 if bad == 0 else 1
    if args.cmd == "stop":
        bad = 0
        for n in _pick(args.components):
            ok, msg = stop_one(n)
            print(msg)
            if not ok and "未在运行" not in msg:
                bad += 1
        return 0 if bad == 0 else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
