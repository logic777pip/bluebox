#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""security/win_compat.py — Windows 10 / Windows 11 适配层（单一事实来源）。

为什么需要这层：
  * Win10 与 Win11 的注册表 `ProductName` 都写 "Windows 10 ..."（Win11 撒谎），
    只能按 **build 号** 判定家族：<22000 是 Win10，>=22000 是 Win11。
  * Win10 1803+ 才有内核 DMA 保护（KernelDmaProtection），Win10 早期版本没有这个键，
    不能把它当成「被关闭」。
  * Win11 24H2（build 26100+）**默认移除 WMIC**（Win10 还有），所以本系统任何地方
    都不调用 wmic，一律走 PowerShell CIM / 原生命令。
  * Win11 强制 UEFI + Secure Boot + TPM 2.0，Win10 可能是 Legacy BIOS/MBR（SecureBoot
    注册表缺失 → 只能报 unknown，不能报 disabled）。
  * PowerShell 5.1 在 Win10/Win11 都有（`%SystemRoot%\\System32\\WindowsPowerShell\\v1.0`），
    统一用 `-EncodedCommand`（UTF-16LE base64）调用，绕开 Windows 命令行引号/编码坑。

用法：
    python -m security.win_compat --info
    python -m security.win_compat --selftest
"""

from __future__ import annotations

import base64
import json
import os
import platform
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

__all__ = [
    "WinInfo", "os_info", "classify", "tool_path", "ps_encoded_command",
    "run_powershell", "capabilities", "compat_notes", "enable_utf8_stdio",
    "open_hklm", "reg_read", "MIN_SUPPORTED_BUILD", "selftest", "SYSTEM_TOOLS",
]

# 最低支持版本：Windows 10 1809（17763）——WinPmem/VSS/PowerShell 5.1/现代 API 均可用
MIN_SUPPORTED_BUILD = 17763

# 能力门限（build 号）
BUILD_KERNEL_DMA_PROTECTION = 17134   # Win10 1803+：KernelDmaProtection 注册表键出现
BUILD_HVCI = 19041                     # Win10 2004+：基于虚拟化的安全 / HVCI 可读
BUILD_WMIC_REMOVED = 26100             # Win11 24H2+：默认不含 wmic.exe
BUILD_SECUREBOOT_ANY = 10240           # Win10 1507+：UEFI SecureBoot\State 键

# build → 市场版本名（注册表 DisplayVersion 缺失时的兜底）
BUILD_NAMES: Dict[int, str] = {
    10240: "1507", 10586: "1511", 14393: "1607", 15063: "1703", 16299: "1709",
    17134: "1803", 17763: "1809", 18362: "1903", 18363: "1909", 19041: "2004",
    19042: "20H2", 19043: "21H1", 19044: "21H2", 19045: "22H2",
    22000: "21H2", 22621: "22H2", 22631: "23H2", 26100: "24H2", 26200: "25H2",
}
SERVER_NAMES: Dict[int, str] = {17763: "Windows Server 2019", 20348: "Windows Server 2022",
                                26100: "Windows Server 2025"}

# 系统工具（Win10/Win11 均在 System32；Win11 24H2+ 无 wmic.exe）
SYSTEM_TOOLS: Dict[str, str] = {
    "powershell": r"System32\WindowsPowerShell\v1.0\powershell.exe",
    "netsh": r"System32\netsh.exe",
    "robocopy": r"System32\robocopy.exe",
    "wevtutil": r"System32\wevtutil.exe",
    "vssadmin": r"System32\vssadmin.exe",
    "wbadmin": r"System32\wbadmin.exe",
    "taskkill": r"System32\taskkill.exe",
    "tasklist": r"System32\tasklist.exe",
    "schtasks": r"System32\schtasks.exe",
    "reg": r"System32\reg.exe",
    "sc": r"System32\sc.exe",
    "curl": r"System32\curl.exe",
    "whoami": r"System32\whoami.exe",
    "wmic": r"System32\wbem\WMIC.exe",
}


# --------------------------------------------------------------------------- #
# 数据结构
# --------------------------------------------------------------------------- #
@dataclass
class WinInfo:
    is_windows: bool = False
    major: int = 0
    minor: int = 0
    build: int = 0
    ubr: int = 0
    display_version: str = ""
    raw_product_name: str = ""
    edition: str = ""
    installation_type: str = ""     # Client / Server
    arch: str = ""
    python_bits: int = 64
    family: str = "other"           # windows11 | windows10 | windows-server | windows-other | linux | other
    friendly_name: str = ""
    supported: bool = False
    unsupported_reason: str = ""

    # ---- 便捷属性 ---- #
    @property
    def is_win10(self) -> bool:
        return self.is_windows and 10240 <= self.build < 22000 and self.family != "windows-server"

    @property
    def is_win11(self) -> bool:
        return self.is_windows and self.build >= 22000 and self.family != "windows-server"

    @property
    def is_server(self) -> bool:
        return self.family == "windows-server"

    @property
    def is_64bit_os(self) -> bool:
        return self.arch in ("AMD64", "ARM64", "x86_64", "aarch64", "arm64")

    @property
    def supports_kernel_dma_protection(self) -> bool:
        return self.is_windows and self.build >= BUILD_KERNEL_DMA_PROTECTION

    @property
    def supports_hvci(self) -> bool:
        return self.is_windows and self.build >= BUILD_HVCI

    @property
    def has_wmic(self) -> bool:
        """Win10 有（虽已弃用）；Win11 24H2+ 默认移除。"""
        if not self.is_windows:
            return False
        return self.build < BUILD_WMIC_REMOVED and tool_path("wmic") is not None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["is_win10"] = self.is_win10
        d["is_win11"] = self.is_win11
        d["is_server"] = self.is_server
        d["is_64bit_os"] = self.is_64bit_os
        return d


# --------------------------------------------------------------------------- #
# 注册表读取（统一 64 位视图）
# --------------------------------------------------------------------------- #
def open_hklm(path: str):
    """以 64 位注册表视图打开 HKLM 子键；不存在/非 Windows 返回 None。

    调用方负责 Close()（或用 with）。SYSTEM 子树不受 WOW64 重定向，但显式 64 位视图
    可避免 32 位 Python 在 SOFTWARE 子树（如 Detection 配置）被重定向到 WOW6432Node。
    """
    if sys.platform != "win32":
        return None
    try:
        import winreg  # noqa: PLC0415
    except Exception:  # noqa: BLE001
        return None
    flags = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    try:
        return winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, flags)
    except OSError:
        return None


def reg_read(path: str, name: str) -> Optional[Any]:
    """读 HKLM\<path>\<name>（64 位视图）；缺失返回 None。"""
    if sys.platform != "win32":
        return None
    try:
        import winreg  # noqa: PLC0415
    except Exception:  # noqa: BLE001
        return None
    k = open_hklm(path)
    if k is None:
        return None
    try:
        val, _ = winreg.QueryValueEx(k, name)
        return val
    except OSError:
        return None
    finally:
        try:
            k.Close()
        except Exception:  # noqa: BLE001
            pass


# 兼容别名（内部历史命名）
_reg_read = reg_read


# --------------------------------------------------------------------------- #
# 版本分类（纯函数，便于离线单测）
# --------------------------------------------------------------------------- #
def classify(build: int, *, installation_type: str = "Client",
             display_version: str = "") -> Dict[str, Any]:
    """按 build 号判定 Windows 家族/名称/支持状态（不依赖注册表，纯函数）。"""
    build = int(build or 0)
    itype = (installation_type or "Client").strip().lower()
    if itype == "server":
        name = SERVER_NAMES.get(build) or f"Windows Server (build {build})"
        return {"family": "windows-server", "friendly_name": name,
                "display_version": display_version, "supported": build >= MIN_SUPPORTED_BUILD}
    if build >= 22000:
        ver = display_version or BUILD_NAMES.get(build) or "?"
        return {"family": "windows11", "friendly_name": f"Windows 11 {ver}".strip(),
                "display_version": ver, "supported": True}
    if build >= 10240:
        ver = display_version or BUILD_NAMES.get(build) or "?"
        return {"family": "windows10", "friendly_name": f"Windows 10 {ver}".strip(),
                "display_version": ver, "supported": build >= MIN_SUPPORTED_BUILD}
    return {"family": "windows-other", "friendly_name": f"Windows (build {build})",
            "display_version": display_version, "supported": False}


def _linux_friendly_name() -> str:
    try:
        osrel = Path("/etc/os-release").read_text(encoding="utf-8", errors="replace")
        vals = {}
        for line in osrel.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                vals[k.strip()] = v.strip().strip('"')
        return vals.get("PRETTY_NAME") or vals.get("NAME") or "Linux"
    except OSError:
        return platform.platform(terse=True)


def os_info(refresh: bool = False) -> WinInfo:
    """返回当前主机 OS 信息（Win10/Win11/Server/Linux；带缓存）。"""
    global _cached_info
    if _cached_info is not None and not refresh:
        return _cached_info
    info = WinInfo(arch=platform.machine() or "",
                   python_bits=64 if sys.maxsize > 2 ** 32 else 32)
    if sys.platform != "win32":
        info.family = "linux" if sys.platform.startswith("linux") else "other"
        info.friendly_name = _linux_friendly_name() if info.family == "linux" else platform.platform()
        info.supported = info.family == "linux"
        if not info.supported:
            info.unsupported_reason = f"unsupported platform: {sys.platform}"
        _cached_info = info
        return info

    key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    ver = platform.version()
    parts = [int(x) for x in (ver.split(".") + ["0", "0", "0"])[:3] if x.isdigit()] or [0, 0, 0]
    try:
        build = int(_reg_read(key, "CurrentBuildNumber") or _reg_read(key, "CurrentBuild") or parts[2])
    except (TypeError, ValueError):
        build = parts[2]
    try:
        ubr = int(_reg_read(key, "UBR") or 0)
    except (TypeError, ValueError):
        ubr = 0
    display_version = str(_reg_read(key, "DisplayVersion") or _reg_read(key, "ReleaseId") or "")
    raw_name = str(_reg_read(key, "ProductName") or "")
    edition = str(_reg_read(key, "EditionID") or "")
    itype = str(_reg_read(key, "InstallationType") or "Client")
    # 某些 Server SKU 的 InstallationType 就是 "Server"；另有 ProductType==3 的线索
    if not itype or itype.lower() == "client":
        try:
            if int(_reg_read(r"SYSTEM\CurrentControlSet\Control\ProductOptions",
                              "ProductType") or 1) != 1:
                itype = "Server"
        except (TypeError, ValueError):
            pass
    cls = classify(build, installation_type=itype, display_version=display_version)
    info.is_windows = True
    info.major, info.minor, info.build, info.ubr = parts[0], parts[1], build, ubr
    info.display_version = cls["display_version"]
    info.raw_product_name = raw_name
    info.edition = edition
    info.installation_type = itype
    info.family = cls["family"]
    info.friendly_name = f"{cls['friendly_name']} (build {build}.{ubr})"
    info.supported = bool(cls["supported"])
    if not info.supported:
        info.unsupported_reason = (f"Windows build {build} 低于最低支持版本 "
                                   f"{MIN_SUPPORTED_BUILD}（Windows 10 1809）")
    _cached_info = info
    return info


_cached_info: Optional[WinInfo] = None


# --------------------------------------------------------------------------- #
# 工具路径 / PowerShell 调用
# --------------------------------------------------------------------------- #
def tool_path(name: str) -> Optional[str]:
    """解析系统工具绝对路径（Win10/Win11 通用）；不存在返回 None。"""
    key = str(name or "").lower().replace(".exe", "")
    rel = SYSTEM_TOOLS.get(key)
    if not rel:
        return None
    if sys.platform != "win32":
        return None
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    p = os.path.join(root, rel)
    return p if os.path.isfile(p) else None


def ps_encoded_command(script: str) -> List[str]:
    """构造 PowerShell 调用：-EncodedCommand(UTF-16LE base64) 规避引号/转义/编码问题。"""
    ps = tool_path("powershell") or "powershell.exe"
    wrapped = script
    # 统一把输出编码设成 UTF-8，避免中文在 GBK 控制台/管道里乱码（Win10/Win11 同）
    prefix = ("$ErrorActionPreference='Stop'; "
              "try{$OutputEncoding=[Console]::OutputEncoding=[Text.Encoding]::UTF8}catch{}; ")
    enc = base64.b64encode((prefix + wrapped).encode("utf-16le")).decode("ascii")
    return [ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-EncodedCommand", enc]


def decode_ps_encoded_command(argv: List[str]) -> str:
    """反解 ps_encoded_command 生成的脚本（供自检/审计）。"""
    if "-EncodedCommand" not in argv:
        return ""
    enc = argv[argv.index("-EncodedCommand") + 1]
    return base64.b64decode(enc).decode("utf-16le")


def run_powershell(script: str, timeout: int = 120) -> subprocess.CompletedProcess:
    """以 EncodedCommand 执行 PowerShell（Win10/Win11 一致），返回 CompletedProcess。"""
    return subprocess.run(ps_encoded_command(script), capture_output=True, timeout=timeout,
                          check=False, text=True, encoding="utf-8", errors="replace")


# --------------------------------------------------------------------------- #
# 能力矩阵 / 说明
# --------------------------------------------------------------------------- #
def capabilities(info: Optional[WinInfo] = None) -> Dict[str, Any]:
    """当前主机上各检测/响应能力的可用性（供 Agent/文档/诊断使用）。"""
    info = info or os_info()
    is_win = info.is_windows
    caps = {
        "os": info.friendly_name,
        "family": info.family,
        "build": info.build,
        "supported": info.supported,
        "windows_family": "win11" if info.is_win11 else ("win10" if info.is_win10 else
                                                         ("server" if info.is_server else "none")),
        "lowlevel_usb": is_win,                       # winreg Enum\USB / USBSTOR
        "lowlevel_dma": is_win,                       # Enum\PCI + KernelDmaProtection（>=1803）
        "lowlevel_dma_posture": bool(is_win and info.supports_kernel_dma_protection),
        "lowlevel_firmware": is_win,                  # SecureBoot\State + 引导文件哈希
        "lowlevel_hvci": bool(is_win and info.supports_hvci),
        "memscan_userland": bool(is_win and info.python_bits == 64
                                 and info.arch in ("AMD64", "x86_64")),
        "memscan_userland_reason": "" if (is_win and info.python_bits == 64 and
                                          info.arch in ("AMD64", "x86_64")) else
        ("需要 64 位 Python + x64 Windows（当前 {0} 位 Python / {1}）".format(
            info.python_bits, info.arch or "?") if is_win else "仅 Windows 支持进程内存扫描"),
        "shadow_copy": bool(is_win and tool_path("vssadmin") and tool_path("robocopy")),
        "powershell": tool_path("powershell") is not None if is_win else False,
        "wmic": info.has_wmic if is_win else False,
        "firewall_netsh": bool(is_win and tool_path("netsh")),
        "event_log_wevtutil": bool(is_win and tool_path("wevtutil")),
        "email_alert": True,
        "online_api": True,
    }
    return caps


def compat_notes(info: Optional[WinInfo] = None) -> List[str]:
    """针对当前 OS 的 Win10/Win11 差异说明（写进诊断/告警/审计）。"""
    info = info or os_info()
    notes: List[str] = []
    if not info.is_windows:
        notes.append(f"当前平台 {info.friendly_name}：Win10/Win11 专属检测（注册表/内存/VSS）"
                     "自动降级为不可用，不产生误报。")
        return notes
    if info.is_win11:
        notes.append("Windows 11：强制 UEFI + Secure Boot + TPM 2.0；"
                     "LSASS 等进程默认受 PPL 保护，内存扫描会跳过不可读进程而不是报错。")
        if not info.has_wmic:
            notes.append("Windows 11 24H2+ 默认移除 WMIC：本系统不使用 wmic，"
                         "全部走 PowerShell CIM / 原生命令，无兼容问题。")
        if info.supports_hvci:
            notes.append("Windows 11 支持 HVCI/内存完整性检测。")
    elif info.is_win10:
        notes.append("Windows 10：可能是 Legacy BIOS/MBR（无 SecureBoot 注册表键 → 报 unknown）；"
                     "内核 DMA 保护需 1803+ 才有对应注册表键。")
        if info.build < MIN_SUPPORTED_BUILD:
            notes.append(f"Windows 10 build {info.build} 低于最低支持版本 {MIN_SUPPORTED_BUILD}"
                         "（1809），部分能力不可用。")
    elif info.is_server:
        notes.append("Windows Server：桌面/外设相关检测口径更宽松（无 USB 外设时零发现）。")
    if info.python_bits == 32 and info.is_64bit_os:
        notes.append("检测到 32 位 Python 运行在 64 位 Windows 上：跨进程内存扫描受限，"
                     "建议改用 64 位 Python（C:\\Program Files\\Python…）。")
    return notes


def enable_utf8_stdio() -> None:
    """把标准输出/错误切到 UTF-8（Win10/Win11 控制台与管道下都安全）。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except Exception:  # noqa: BLE001
            pass


# --------------------------------------------------------------------------- #
# 自检
# --------------------------------------------------------------------------- #
def selftest() -> Dict[str, Any]:
    checks: List[Tuple[str, bool, str]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))

    # 分类：Win10 / Win11 / Server / 未来 build
    c = classify(19045)
    add("classify: 19045 → Win10 22H2", c["family"] == "windows10" and
        c["friendly_name"] == "Windows 10 22H2" and c["supported"], str(c))
    c = classify(19045, display_version="22H2")
    add("classify: DisplayVersion 优先", c["friendly_name"] == "Windows 10 22H2", str(c))
    c = classify(17763)
    add("classify: 17763 → Win10 1809（最低支持）", c["family"] == "windows10" and c["supported"]
        and c["friendly_name"] == "Windows 10 1809", str(c))
    c = classify(17134)
    add("classify: 17134 → Win10 1803 不支持", c["family"] == "windows10" and not c["supported"],
        str(c))
    for b, name in ((22000, "Windows 11 21H2"), (22621, "Windows 11 22H2"),
                    (22631, "Windows 11 23H2"), (26100, "Windows 11 24H2")):
        c = classify(b)
        add(f"classify: {b} → {name}", c["family"] == "windows11" and c["friendly_name"] == name
            and c["supported"], str(c))
    c = classify(26300, display_version="")
    add("classify: 未来 build 26300 不误判", c["family"] == "windows11" and c["supported"], str(c))
    c = classify(20348, installation_type="Server")
    add("classify: 20348 Server → Windows Server 2022",
        c["family"] == "windows-server" and c["friendly_name"] == "Windows Server 2022"
        and c["supported"], str(c))

    # 能力门限
    w10 = WinInfo(is_windows=True, build=19045, family="windows10", arch="AMD64",
                  friendly_name="Windows 10 22H2", supported=True)
    w10_old = WinInfo(is_windows=True, build=16299, family="windows10", arch="AMD64")
    w11 = WinInfo(is_windows=True, build=26100, family="windows11", arch="AMD64",
                  friendly_name="Windows 11 24H2", supported=True)
    add("cap: Win10 22H2 有 DMA 保护姿势 & HVCI 能力",
        w10.supports_kernel_dma_protection and w10.supports_hvci and w10.is_win10
        and not w10.is_win11, w10.friendly_name)
    add("cap: Win10 1709 无 DMA 保护注册表能力", not w10_old.supports_kernel_dma_protection)
    add("cap: Win11 24H2 判定为 win11 且 s 能力齐备",
        w11.is_win11 and w11.supports_kernel_dma_protection and w11.supports_hvci)

    # PowerShell EncodedCommand 往返
    argv = ps_encoded_command("Write-Output '中文 测试 \"quoted\" $x'")
    script = decode_ps_encoded_command(argv)
    add("ps: EncodedCommand 往返一致（含中文/引号）",
        "中文 测试" in script and '-EncodedCommand' in argv and argv[1] == "-NoProfile",
        script[:80])
    add("ps: 输出编码前缀存在", "OutputEncoding" in script, script[:60])

    # 当前主机探测
    info = os_info(refresh=True)
    if sys.platform == "win32":
        add("host: 识别为 Windows 家族",
            info.is_windows and info.family in ("windows10", "windows11", "windows-server"),
            f"{info.family} build={info.build}.{info.ubr} arch={info.arch}")
        add("host: friendly_name 含 build", "build" in info.friendly_name, info.friendly_name)
        add("host: tool_path(powershell) 存在", tool_path("powershell") is not None,
            str(tool_path("powershell")))
        add("host: tool_path(robocopy) 存在", tool_path("robocopy") is not None)
        caps = capabilities(info)
        add("host: capabilities 带 windows_family", caps["windows_family"] in
            ("win10", "win11", "server"), json.dumps(caps, ensure_ascii=False)[:200])
        add("host: compat_notes 非空", len(compat_notes(info)) >= 1)
        note = " ".join(compat_notes(info))
        if info.is_win11 and not info.has_wmic:
            add("host: Win11 无 wmic 时给出说明", "WMIC" in note, note[:100])
    else:
        add("host: 非 Windows 识别为 linux/other",
            info.family in ("linux", "other"), info.friendly_name)
        add("host: 非 Windows tool_path 返回 None", tool_path("powershell") is None)

    passed = sum(1 for _, ok, _ in checks if ok)
    failed = len(checks) - passed
    return {"passed": passed, "failed": failed, "total": len(checks),
            "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks]}


def main(argv: Optional[List[str]] = None) -> int:
    import argparse  # noqa: PLC0415
    enable_utf8_stdio()
    ap = argparse.ArgumentParser(description="Windows 10/11 适配层")
    ap.add_argument("--info", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    def emit(text: str) -> None:
        if args.out:
            p = Path(args.out)
            if not p.is_absolute():
                p = Path(__file__).resolve().parents[1] / p
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"已写入 {p}")
        else:
            print(text)

    if args.selftest:
        res = selftest()
        if args.json:
            emit(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            lines = [f"[{'PASS' if c['ok'] else 'FAIL'}] {c['name']}"
                     + (f"  ({c['detail']})" if not c["ok"] else "") for c in res["checks"]]
            lines.append(f"\n通过 {res['passed']} / 失败 {res['failed']} / 共 {res['total']}")
            emit("\n".join(lines))
        return 0 if res["failed"] == 0 else 1
    info = os_info(refresh=True)
    payload = {"info": info.to_dict(), "capabilities": capabilities(info),
               "notes": compat_notes(info)}
    if args.json:
        emit(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        lines = [f"OS: {info.friendly_name}", f"family: {info.family}  arch={info.arch}  "
                 f"python_bits={info.python_bits}", f"supported: {info.supported}"]
        if info.unsupported_reason:
            lines.append(f"原因: {info.unsupported_reason}")
        lines.append("能力：" + json.dumps(payload["capabilities"], ensure_ascii=False))
        lines.append("说明：")
        lines.extend(f"  - {n}" for n in payload["notes"])
        emit("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
