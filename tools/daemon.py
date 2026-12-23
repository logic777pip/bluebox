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
ALL = ["ids", "monitor", "p2p", "gui"]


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
def components(llm: bool = False) -> Dict[str, List[str]]:
    py = _py()
    host = _hostname()
    mon = [py, "tools/net_sensor.py", "--loop", "--interval", "15", "--notify",
           "--log-file", str(LOGS / "net_sensor.log")]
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
        "gui": [py, "gui/server.py", "--read-only"],
    }


def _spawn(argv: List[str], out_file: Path) -> int:
    RUN.mkdir(parents=True, exist_ok=True)
    fh = open(out_file, "ab")
    kw: Dict[str, Any] = {}
    if os.name == "nt":
        kw["creationflags"] = 0x08000000 | 0x00000200   # CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
    try:
        p = subprocess.Popen(argv, cwd=str(ROOT), stdin=subprocess.DEVNULL,
                             stdout=fh, stderr=subprocess.STDOUT, close_fds=True, **kw)
    finally:
        fh.close()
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
        comps[name] = {
            "pid": pid, "alive": alive,
            "uptime_s": int(now - float(st.get("started") or now)) if alive else 0,
            "log": str(out_path(name).relative_to(ROOT)) if out_path(name).exists() else "",
            "argv": st.get("argv") or [],
        }
    return {"components": comps, "gui_url": gui_url(), "when": now}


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
    print("组件      状态      pid       已运行    日志")
    for name, c in st["components"].items():
        if c["alive"]:
            up = int(c["uptime_s"])
            human = f"{up // 3600:02d}:{(up % 3600) // 60:02d}:{up % 60:02d}"
            state, pid, log = "运行中", str(c["pid"]), c["log"]
        elif c["pid"]:
            state, pid, log = "已退出", str(c["pid"]), c["log"]
        else:
            state, pid, log = "未启动", "-", "-"
        print(f"{name:<10}{state:<9} {pid:<10} {human if c['alive'] else '-':<9} {log}")
    for name, c in st["components"].items():
        if (not c["alive"]) and c["pid"] and c["log"]:
            tail = _tail_line(ROOT / c["log"])
            if tail:
                print(f"  {name} 退出原因（日志末行）：{tail}")
    if st.get("gui_url"):
        print(f"\nGUI 控制台：{st['gui_url']}")
    else:
        print("\nGUI 控制台：未运行（python tools\\daemon.py start --components gui）")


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

    print(f"  {ok}/{total} 通过")
    return 0 if ok == total else 1


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _pick(spec: Optional[str]) -> List[str]:
    if not spec or spec == "all":
        return list(ALL)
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
    p.add_argument("--llm", action="store_true", help="net_sensor 调用本地模型研判")
    p.add_argument("--open", action="store_true", help="启动后自动打开 GUI 控制台")

    p = sub.add_parser("stop", help="停止组件")
    p.add_argument("--components", default="all")

    p = sub.add_parser("restart", help="重启组件")
    p.add_argument("--components", default="all")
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
        names = _pick(args.components)
        if args.cmd == "restart":
            for n in names:
                if read_pid(n):
                    print(stop_one(n)[1])
        comps = components(llm=bool(getattr(args, "llm", False)))
        bad = 0
        for n in names:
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
