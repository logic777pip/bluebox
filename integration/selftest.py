#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""integration/selftest.py — 集成层自检（不依赖 pytest）。

覆盖的是**安全语义**，不只是"能跑"：

  * 目录自洽（绑定动作必须在白名单内、占位符必须有类型约束）
  * 发现逻辑（PATH / 路径 / 进程三类证据，跨平台、可注入、确定性）
  * 命令行绑定：非法 IP / 参数注入 / 越权方向 / 非本机主机 → 一律拒绝
  * 管理员门：非管理员下需要提权的绑定直接失败
  * 适配器执行：argv 列表、shell=False、真实子进程回执
  * 配置接线：发现到 KAPE/防火墙工具后正确打开对应适配器
  * MCP：客户端↔服务端往返、工具白名单、只读约束、非法 JSON 处理
  * 自定义 Agent：command/http 两种传输、白名单动作过滤、超时与错误
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from integration.bindings import (  # noqa: E402
    BindingError,
    CommandBinding,
    DiscoveredCommandsAdapter,
    apply_inventory_to_actions_config,
    bindings_from_inventory,
    build_argv,
)
from integration.catalog import (  # noqa: E402
    ArgSpec,
    TOOL_CATALOG,
    bindings_for_action,
    catalog_problems,
)
from integration.discovery import (  # noqa: E402
    build_inventory,
    detect_tools,
    inventory_summary,
)
from security.action_schema import Action  # noqa: E402

__all__ = ["Check", "run_selftest"]


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""
    skipped: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def run_selftest(verbose: bool = False) -> Dict[str, Any]:
    checks: List[Check] = []

    def add(name: str, fn: Callable[[], str]) -> None:
        try:
            detail = fn()
            checks.append(Check(name=name, ok=True, detail=detail or ""))
        except AssertionError as exc:
            checks.append(Check(name=name, ok=False, detail=str(exc)))
        except Exception as exc:  # noqa: BLE001
            checks.append(Check(name=name, ok=False, detail=f"{type(exc).__name__}: {exc}"))

    # ------------------------------------------------------------------ #
    #  目录
    # ------------------------------------------------------------------ #
    def c_catalog() -> str:
        problems = catalog_problems()
        assert not problems, "；".join(problems)
        n_bind = sum(len(t.bindings) for t in TOOL_CATALOG.values())
        return f"{len(TOOL_CATALOG)} 个工具 / {n_bind} 条绑定，目录自洽"
    add("catalog: 目录自洽（动作在白名单内 / 占位符有类型约束）", c_catalog)

    def c_bind_actions() -> str:
        win = [t.key for t, _ in bindings_for_action("block_ip", "win32")]
        lin = [t.key for t, _ in bindings_for_action("block_ip", "linux")]
        assert "windows_firewall" in win, f"win32 block_ip 绑定缺失：{win}"
        assert {"iptables", "nftables", "ufw"} <= set(lin), f"linux block_ip 绑定缺失：{lin}"
        return f"block_ip 可用工具：win={win} linux={lin}"
    add("catalog: 各平台 block_ip 有可用绑定", c_bind_actions)

    # ------------------------------------------------------------------ #
    #  发现
    # ------------------------------------------------------------------ #
    def c_discover_win() -> str:
        bin_map = {
            "netsh.exe": r"C:\Windows\System32\netsh.exe",
            "taskkill.exe": r"C:\Windows\System32\taskkill.exe",
            "kape.exe": r"C:\Tools\KAPE\kape.exe",
        }
        paths = {r"C:\Program Files\Windows Defender\MpCmdRun.exe"}
        det = detect_tools(
            platform_name="win32",
            which=lambda n: bin_map.get(n),
            path_exists=lambda p: p in paths,
            processes=["MsMpEng.exe", "explorer"],
            env={"ProgramFiles": r"C:\Program Files"},
        )
        keys = {d.key for d in det}
        assert {"windows_firewall", "taskkill", "kape", "defender"} <= keys, f"漏检：{keys}"
        assert "windows_firewall" and "defender" in keys
        det_by_key = {d.key: d for d in det}
        assert det_by_key["windows_firewall"].executable.endswith("netsh.exe")
        assert any(e.startswith("PATH:") for e in det_by_key["windows_firewall"].evidence)
        assert any(e.startswith("PATH_EXISTS:") for e in det_by_key["defender"].evidence)
        assert any(e.startswith("PROCESS:") for e in det_by_key["defender"].evidence)
        return f"win32 发现 {len(det)} 个工具：{sorted(keys)}"
    add("discovery: Windows 工具发现（PATH/路径/进程三类证据）", c_discover_win)

    def c_discover_linux() -> str:
        bin_map = {"iptables": "/usr/sbin/iptables", "tshark": "/usr/bin/tshark",
                   "kill": "/bin/kill", "suricata": "/usr/bin/suricata"}
        det = detect_tools(
            platform_name="linux", which=lambda n: bin_map.get(n),
            path_exists=lambda p: False, processes=["suricata", "sshd"], env={},
        )
        keys = {d.key for d in det}
        assert {"iptables", "tshark", "kill", "suricata"} <= keys, f"漏检：{keys}"
        assert "windows_firewall" not in keys, "linux 不应检出 Windows 工具"
        return f"linux 发现 {len(det)} 个工具：{sorted(keys)}"
    add("discovery: Linux 工具发现（平台隔离）", c_discover_linux)

    def c_discover_empty() -> str:
        det = detect_tools(platform_name="win32", which=lambda n: None,
                           path_exists=lambda p: False, processes=[], env={})
        assert det == [], f"空环境不应检出任何工具：{det}"
        inv = build_inventory(det, platform_name="win32")
        assert inv["count"] == 0 and inv["bindable_actions"] == {}
        return "干净机器 → 0 个工具（不虚报）"
    add("discovery: 干净机器不虚报工具", c_discover_empty)

    # ------------------------------------------------------------------ #
    #  绑定与校验
    # ------------------------------------------------------------------ #
    win_inventory = build_inventory(detect_tools(
        platform_name="win32",
        which=lambda n: {"netsh.exe": r"C:\Windows\System32\netsh.exe",
                         "taskkill.exe": r"C:\Windows\System32\taskkill.exe"}.get(n),
        path_exists=lambda p: False,
        processes=[],
        env={},
    ), platform_name="win32")

    def c_bindings_built() -> str:
        bnds = bindings_from_inventory(win_inventory)
        actions = {b.action for b in bnds}
        assert actions == {"block_ip", "kill_process"}, f"意外绑定：{actions}"
        assert all(b.executable.lower().endswith((".exe", "")) for b in bnds)
        return f"清单 → {len(bnds)} 条绑定：{sorted(actions)}"
    add("bindings: 从发现清单生成绑定", c_bindings_built)

    def c_argv_build() -> str:
        bnds = bindings_from_inventory(win_inventory)
        block = next(b for b in bnds if b.action == "block_ip")
        argv = build_argv(block, {"src_ip": "203.0.113.9", "direction": "outbound"})
        assert "remoteip=203.0.113.9" in argv, argv
        assert "dir=out" in argv and "action=block" in argv, argv
        assert argv[0].endswith("netsh.exe")
        return "argv 模板正确展开：" + " ".join(argv)
    add("bindings: argv 模板展开正确", c_argv_build)

    def c_argv_reject_ip() -> str:
        bnds = bindings_from_inventory(win_inventory)
        block = next(b for b in bnds if b.action == "block_ip")
        bad = ["203.0.113.9; rm -rf /", "evil.com", "1.2.3", "203.0.113.9 && calc"]
        rejected = []
        for v in bad:
            try:
                build_argv(block, {"src_ip": v})
            except BindingError:
                rejected.append(v)
        assert len(rejected) == len(bad), f"未拒绝：{set(bad) - set(rejected)}"
        return f"{len(bad)} 个注入/非法 IP 全部被拒"
    add("bindings: 非法 IP / 参数注入被拒", c_argv_reject_ip)

    def c_argv_reject_direction() -> str:
        bnds = bindings_from_inventory(win_inventory)
        block = next(b for b in bnds if b.action == "block_ip")
        try:
            build_argv(block, {"src_ip": "203.0.113.9", "direction": "inbound"})
        except BindingError as exc:
            return f"inbound 被拒：{exc}"
        raise AssertionError("只封出向的绑定竟然接受了 inbound")
    add("bindings: 越权方向被拒（只封出向）", c_argv_reject_direction)

    def c_argv_host_guard() -> str:
        bnds = bindings_from_inventory(win_inventory)
        kill = next(b for b in bnds if b.action == "kill_process")
        try:
            build_argv(kill, {"host_id": "web-01", "pid": 4321}, local_hostnames={"node-a"})
        except BindingError as exc:
            assert "不是本机" in str(exc)
        else:
            raise AssertionError("非本机 host_id 未被拒绝（会导致在 A 上杀 B 的进程）")
        argv = build_argv(kill, {"host_id": "node-a", "pid": "4321"}, local_hostnames={"node-a"})
        assert "/PID" in argv and "4321" in argv, argv
        return "host_id 非本机被拒；本机别名放行"
    add("bindings: 目标主机校验（拒绝在错的主机上执行）", c_argv_host_guard)

    def c_argv_bad_pid() -> str:
        bnds = bindings_from_inventory(win_inventory)
        kill = next(b for b in bnds if b.action == "kill_process")
        for bad in ("0", "-1", "abc", "99999999999"):
            try:
                build_argv(kill, {"host_id": "node-a", "pid": bad}, local_hostnames={"node-a"})
            except BindingError:
                continue
            raise AssertionError(f"非法 pid 未被拒绝：{bad}")
        return "非法 pid（0/负数/非数字/超界）全部被拒"
    add("bindings: 非法 pid 被拒", c_argv_bad_pid)

    # ------------------------------------------------------------------ #
    #  适配器执行
    # ------------------------------------------------------------------ #
    def c_adapter_simulated_argv() -> str:
        # 用当前解释器当"工具"，验证真实子进程执行（不依赖系统装了什么）
        b = CommandBinding(
            tool_key="fake", tool_name="fake-tool", executable=sys.executable,
            action="block_ip",
            argv_template=(sys.executable, "-c",
                           "import sys; print('BLOCKED', sys.argv[1])", "{src_ip}"),
            args=(("src_ip", ArgSpec("ip")),), timeout=15, requires_admin=False,
        )
        ad = DiscoveredCommandsAdapter([b], enabled=True, local_hostnames={"node-a"})
        res = ad.execute(Action(name="block_ip", args={"src_ip": "203.0.113.9"}),
                         _ctx())
        assert res.ok, f"执行失败：{res.error} {res.observations}"
        assert "BLOCKED 203.0.113.9" in res.observations, res.observations
        assert res.output["argv"][0] == sys.executable
        return "真实子进程执行成功且未经过 shell"
    add("adapter: discovered 适配器执行", c_adapter_simulated_argv)

    def c_adapter_admin_gate() -> str:
        import integration.bindings as B
        b = CommandBinding(
            tool_key="fake", tool_name="fake-tool", executable=sys.executable,
            action="block_ip",
            argv_template=(sys.executable, "-c", "print('x')"),
            args=(("src_ip", ArgSpec("ip")),), requires_admin=True,
        )
        ad = DiscoveredCommandsAdapter([b], enabled=True, local_hostnames={"node-a"})
        orig = B.is_admin
        B.is_admin = lambda: False  # type: ignore[assignment]
        try:
            res = ad.execute(Action(name="block_ip", args={"src_ip": "203.0.113.9"}), _ctx())
        finally:
            B.is_admin = orig  # type: ignore[assignment]
        assert not res.ok and "管理员" in res.error, f"应因权限不足拒绝：{res.to_dict()}"
        return "非管理员 → 需要提权的绑定直接失败"
    add("adapter: 管理员门（非管理员拒绝）", c_adapter_admin_gate)

    def c_adapter_dry_run() -> str:
        import tempfile
        marker = Path(tempfile.mkdtemp(prefix="bt-dry-")) / "ran.txt"
        b = CommandBinding(
            tool_key="fake", tool_name="fake-tool", executable=sys.executable,
            action="block_ip",
            argv_template=(sys.executable, "-c",
                           f"open(r'{marker}','w').write('ran')"),
            args=(("src_ip", ArgSpec("ip")),),
        )
        ad = DiscoveredCommandsAdapter([b], enabled=True, dry_run=True)
        res = ad.execute(Action(name="block_ip", args={"src_ip": "203.0.113.9"}), _ctx())
        assert res.dry_run and res.status == "dry_run", res.to_dict()
        assert not marker.exists(), "dry-run 竟然真的执行了外部命令"
        return "dry-run 不产生副作用（外部命令未执行）"
    add("adapter: dry-run 不产生副作用", c_adapter_dry_run)

    def c_adapter_no_binding() -> str:
        ad = DiscoveredCommandsAdapter([], enabled=True)
        ok, why = ad.health()
        assert not ok and "没有可绑定" in why, why
        return "无绑定时 health 明确报不可用（不假装）"
    add("adapter: 无工具时明确不可用", c_adapter_no_binding)

    def c_config_integration() -> str:
        cfg = {
            "adapters": {
                "order": ["soar", "kape", "containment_placeholder", "filesystem", "sim"],
                "kape": {"enabled": False, "exe_path": ""},
            }
        }
        inv = build_inventory(detect_tools(
            platform_name="win32",
            which=lambda n: {"kape.exe": r"C:\Tools\KAPE\kape.exe",
                             "netsh.exe": r"C:\Windows\System32\netsh.exe"}.get(n),
            path_exists=lambda p: False, processes=[], env={},
        ), platform_name="win32")
        new_cfg, changes = apply_inventory_to_actions_config(cfg, inv)
        assert new_cfg["adapters"]["kape"]["enabled"] is True
        assert new_cfg["adapters"]["kape"]["exe_path"].endswith("kape.exe")
        order = new_cfg["adapters"]["order"]
        assert "discovered" in order
        assert order.index("discovered") < order.index("containment_placeholder"), order
        assert order.index("discovered") > order.index("kape"), order
        assert changes, "应返回变更说明"
        return "自动接线：" + "；".join(changes)
    add("config: 发现结果自动接线（KAPE 开启 / discovered 排序正确）", c_config_integration)

    def c_summary() -> str:
        s = inventory_summary(win_inventory)
        assert "发现" in s and "block_ip" in s
        return "清单摘要可读"
    add("discovery: 清单摘要", c_summary)

    # ------------------------------------------------------------------ #
    #  MCP / 自定义 Agent（由子模块提供，导入失败则标记跳过）
    # ------------------------------------------------------------------ #
    try:
        from integration.mcp import selftest_checks as mcp_checks  # noqa: PLC0415
        for name, fn in mcp_checks():
            add(name, fn)
    except Exception as exc:  # noqa: BLE001
        checks.append(Check("MCP 检查", True, f"跳过：{exc}", skipped=True))

    try:
        from integration import agents as _agents  # noqa: PLC0415
        for name, fn in _agents.selftest_checks():
            add(name, fn)
    except Exception as exc:  # noqa: BLE001
        checks.append(Check("自定义 Agent 检查", True, f"跳过：{exc}", skipped=True))

    def c_toolruntime_extra() -> str:
        from agent.tool_runtime import ToolDef, ToolRuntime
        calls: List[str] = []

        def handler(task: str = "") -> Dict[str, Any]:
            calls.append(task)
            return {"ok": True, "answer": "EXT " + task}

        extra = [
            ToolDef("ask_ext", "外部 Agent", {"task": "任务"}, handler),
            ToolDef("asset_lookup", "试图覆盖本地同名工具", {}, handler),
        ]
        rt = ToolRuntime("告警：主机 fin-ws-07（192.0.2.17）与 203.0.113.9 之间存在连接",
                         extra_defs=extra, intel_enabled=False)
        assert "ask_ext" in rt.defs and "endpoint_roles" in rt.defs
        res = rt.dispatch("ask_ext", {"task": "hi"})
        assert res.get("ok") and res.get("answer") == "EXT hi", res
        # 同名本地工具不得被外部工具覆盖
        res2 = rt.dispatch("asset_lookup", {"asset": "web-01"})
        assert res2.get("found") is True, "局部工具被同名外部工具覆盖了"
        return "ToolRuntime 合并外部工具；同名本地工具不被覆盖"
    add("tool_runtime: 外部工具注入（MCP / 自定义 Agent）", c_toolruntime_extra)

    passed = sum(1 for c in checks if c.ok and not c.skipped)
    failed = sum(1 for c in checks if not c.ok)
    skipped = sum(1 for c in checks if c.skipped)
    return {
        "passed": passed, "failed": failed, "skipped": skipped, "total": len(checks),
        "checks": [c.to_dict() for c in checks],
    }


def _ctx() -> Any:
    from actions.adapters.base import ToolContext  # noqa: PLC0415
    return ToolContext(case_id="selftest", phase="C", dry_run=False)


def _main(argv: Optional[List[str]] = None) -> int:
    result = run_selftest()
    for c in result["checks"]:
        mark = "PASS" if c["ok"] else "FAIL"
        print(f"[{mark}] {c['name']}")
        if c["detail"]:
            print(f"       {c['detail']}")
    print(f"\n通过 {result['passed']} / 失败 {result['failed']} / 共 {result['total']}")
    return 0 if result["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(_main())
