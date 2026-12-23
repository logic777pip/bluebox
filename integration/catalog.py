#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""integration/catalog.py — 已知安全工具的**能力目录**与安全命令绑定模板。

定位
----
`integration/discovery.py` 回答「这台机器上装了什么」，
本文件回答「装了的这些东西**能用来做哪些 PDCERF 动作**、对应的命令行是什么」。

设计红线
--------
* **只用 argv 列表，绝不用 shell 字符串**。模板里的占位符 `{src_ip}` / `{pid}` 只能被
  `integration/bindings.py` 的严格类型校验器替换（IP / 整数 / 枚举 / ID），
  不允许把模型给的自由文本拼进命令行。这是 R3「模型输出必须校验后才能执行」在
  命令行场景下的落地方式。
* **只收录防御侧工具**。EDR/AV/防火墙/IDS/DFIR/SIEM 一律可以；不收录任何
  凭据窃取、扫描爆破、免杀、横向移动类工具。
* **只收录语义对得上的绑定**。不是"有这个工具就硬凑一个动作"：
  例如 ClamAV 能扫描但不能替我们「隔离任意文件」，那就只进清单、不绑动作。
* 每条绑定都必须说明**边界**（`notes`），例如 TTL 不生效、仅封出向、需要管理员。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

__all__ = [
    "ArgSpec",
    "ActionBinding",
    "ToolSpec",
    "TOOL_CATALOG",
    "get_tool",
    "all_tools",
    "tools_for_platform",
    "bindings_for_action",
    "catalog_problems",
]

# 参数校验类型（由 bindings.validate_arg 实现，与这里保持同源）
ARG_KINDS = ("ip", "int", "port", "id", "enum", "path")


@dataclass(frozen=True)
class ArgSpec:
    """一个命令行占位符的取值约束。"""

    kind: str                                  # ip | int | port | id | enum | path
    min: int = 0
    max: int = 0
    choices: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ActionBinding:
    """把某个 PDCERF 动作映射成一条具体命令行。"""

    action: str
    argv: Tuple[str, ...]
    args: Tuple[Tuple[str, ArgSpec], ...] = ()
    mode: str = "write"                        # read | write
    timeout: int = 30
    requires_admin: bool = False
    # (参数名, 允许取值)：参数存在但不在其中 → 拒绝（例如只封出向的工具不接受 inbound）
    guards: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()
    notes: str = ""

    @property
    def arg_map(self) -> Dict[str, ArgSpec]:
        return dict(self.args)


@dataclass(frozen=True)
class ToolSpec:
    """一个已安装的安全工具及其可用能力。"""

    key: str
    name: str
    kind: str                                  # firewall | av | edr | ids | siem | dfir | forensics | sandbox | log
    vendor: str
    platforms: Tuple[str, ...]                 # win32 / linux / darwin
    probes: Tuple[str, ...] = ()               # 通过 PATH 查找的可执行文件
    paths: Tuple[str, ...] = ()                # 常见安装路径（%VAR% 可展开）
    processes: Tuple[str, ...] = ()            # 运行中进程/服务名（小写，不含 .exe）
    version_args: Tuple[str, ...] = ("--version",)
    bindings: Tuple[ActionBinding, ...] = ()
    priority: int = 100                        # 同一动作多个工具可用时，小的优先
    notes: str = ""

    @property
    def bindable_actions(self) -> Tuple[str, ...]:
        return tuple(b.action for b in self.bindings)


# --------------------------------------------------------------------------- #
#  目录
# --------------------------------------------------------------------------- #

TOOL_CATALOG: Dict[str, ToolSpec] = {

    # ======================= Windows ======================= #

    "windows_firewall": ToolSpec(
        key="windows_firewall", name="Windows Defender 防火墙（netsh）", kind="firewall",
        vendor="Microsoft", platforms=("win32",),
        probes=("netsh.exe",),
        paths=(r"%SystemRoot%\System32\netsh.exe",),
        version_args=(),
        priority=10,
        bindings=(
            ActionBinding(
                action="block_ip",
                argv=("netsh", "advfirewall", "firewall", "add", "rule",
                      "name=BT-Block-{src_ip}", "dir=out", "action=block",
                      "remoteip={src_ip}", "enable=yes", "profile=any"),
                args=(("src_ip", ArgSpec("ip")),),
                mode="write", timeout=20, requires_admin=True,
                guards=(("direction", ("outbound", "both", "")),),
                notes=("只封「本机 → 对端」出向；direction=inbound 会被拒绝（回连场景应堵出向）。"
                       "规则名固定 BT-Block-<ip> 便于回收；ttl_seconds **不会被 enforcement**，"
                       "需由网管/回收任务清理。"),
            ),
        ),
        notes="Windows 自带；无需安装。",
    ),

    "taskkill": ToolSpec(
        key="taskkill", name="taskkill", kind="edr",
        vendor="Microsoft", platforms=("win32",),
        probes=("taskkill.exe",),
        paths=(r"%SystemRoot%\System32\taskkill.exe",),
        version_args=(),
        priority=20,
        bindings=(
            ActionBinding(
                action="kill_process",
                argv=("taskkill", "/PID", "{pid}", "/F"),
                args=(("pid", ArgSpec("int", min=1, max=4194304)),),
                mode="write", timeout=15, requires_admin=False,
                notes="终止其他用户/系统进程通常需要管理员；否则返回拒绝访问。仅作用于本机。",
            ),
        ),
    ),

    "kape": ToolSpec(
        key="kape", name="KAPE", kind="forensics",
        vendor="Eric Zimmerman", platforms=("win32",),
        probes=("kape.exe",),
        paths=(r"C:\Tools\KAPE\kape.exe", r"%KAPE_HOME%\kape.exe"),
        version_args=(),
        priority=10,
        notes=("取证采集请使用专用适配器 actions/adapters/kape.py（有管理员校验、产物大小预算、"
               "路径 jail）；发现到它会把 adapters.kape.enabled 自动置真。"),
    ),

    "sandboxie": ToolSpec(
        key="sandboxie", name="Sandboxie-Plus", kind="sandbox",
        vendor="Schnz / Sandboxie-Plus", platforms=("win32",),
        probes=("Sandboxie-Plus.exe", "Start.exe", "SbieCtrl.exe"),
        paths=(r"%ProgramFiles%\Sandboxie-Plus\Start.exe",
               r"%ProgramFiles%\Sandboxie-Plus\Sandboxie-Plus.exe"),
        processes=("sandboxie-plus", "sbiectrl", "sbiey"),
        version_args=(),
        priority=20,
        notes=("载荷提取/静态分析/人工交接 使用专用适配器 actions/adapters/sandboxie.py；"
               "⚠ 不存在「AI 动态引爆」的适配器或开关（见 action_schema 注释）。"),
    ),

    "defender": ToolSpec(
        key="defender", name="Microsoft Defender", kind="av",
        vendor="Microsoft", platforms=("win32",),
        probes=("MpCmdRun.exe",),
        paths=(r"%ProgramFiles%\Windows Defender\MpCmdRun.exe",
               r"%ProgramData%\Microsoft\Windows Defender\Platform"),
        processes=("msmpeng",),
        version_args=(),
        priority=30,
        notes=("可用 -Scan 做只读扫描；但其隔离/清除语义无法安全映射到我们的 quarantine_file"
               "（不能指定任意路径），因此**只进清单不绑动作**。"),
    ),

    "sysmon": ToolSpec(
        key="sysmon", name="Sysmon", kind="edr",
        vendor="Sysinternals", platforms=("win32",),
        probes=("sysmon64.exe", "sysmon.exe"),
        paths=(r"%SystemRoot%\Sysmon64.exe", r"%SystemRoot%\Sysmon.exe"),
        processes=("sysmon64", "sysmon"),
        version_args=(),
        notes="遥测走 Windows 事件日志（Microsoft-Windows-Sysmon/Operational），由检测侧 / SIEM 消费。",
    ),

    # ======================= Linux / 通用 ======================= #

    "iptables": ToolSpec(
        key="iptables", name="iptables", kind="firewall",
        vendor="Netfilter", platforms=("linux",),
        probes=("iptables",),
        paths=("/usr/sbin/iptables", "/sbin/iptables"),
        priority=10,
        bindings=(
            ActionBinding(
                action="block_ip",
                argv=("iptables", "-I", "OUTPUT", "-d", "{src_ip}", "-j", "DROP"),
                args=(("src_ip", ArgSpec("ip")),),
                mode="write", timeout=15, requires_admin=True,
                guards=(("direction", ("outbound", "both", "")),),
                notes=("写入 OUTPUT 链首；ttl_seconds 不生效，需回收任务清理。"
                       "容器/无 NET_ADMIN 能力时会失败。"),
            ),
        ),
    ),

    "nftables": ToolSpec(
        key="nftables", name="nftables（nft）", kind="firewall",
        vendor="Netfilter", platforms=("linux",),
        probes=("nft",),
        paths=("/usr/sbin/nft", "/sbin/nft"),
        priority=20,
        bindings=(
            ActionBinding(
                action="block_ip",
                argv=("nft", "add", "rule", "inet", "filter", "output",
                      "ip", "daddr", "{src_ip}", "drop"),
                args=(("src_ip", ArgSpec("ip")),),
                mode="write", timeout=15, requires_admin=True,
                guards=(("direction", ("outbound", "both", "")),),
                notes="要求 host 上已存在 inet filter 表与 output 链（默认配置通常有）。",
            ),
        ),
    ),

    "ufw": ToolSpec(
        key="ufw", name="UFW", kind="firewall",
        vendor="Canonical", platforms=("linux",),
        probes=("ufw",),
        paths=("/usr/sbin/ufw",),
        priority=30,
        bindings=(
            ActionBinding(
                action="block_ip",
                argv=("ufw", "--force", "deny", "out", "to", "{src_ip}"),
                args=(("src_ip", ArgSpec("ip")),),
                mode="write", timeout=20, requires_admin=True,
                guards=(("direction", ("outbound", "both", "")),),
                notes="--force 跳过交互确认；规则写入 ufw 持久化配置。",
            ),
        ),
    ),

    "kill": ToolSpec(
        key="kill", name="kill（procps）", kind="edr",
        vendor="procps-ng", platforms=("linux", "darwin"),
        probes=("kill",),
        paths=("/bin/kill", "/usr/bin/kill"),
        priority=30,
        bindings=(
            ActionBinding(
                action="kill_process",
                argv=("kill", "-9", "{pid}"),
                args=(("pid", ArgSpec("int", min=1, max=4194304)),),
                mode="write", timeout=10, requires_admin=False,
                notes="SIGKILL 不可被进程捕获；杀他人进程需 root。仅作用于本机。",
            ),
        ),
    ),

    "tshark": ToolSpec(
        key="tshark", name="Wireshark / tshark", kind="dfir",
        vendor="Wireshark", platforms=("linux", "win32", "darwin"),
        probes=("tshark",),
        paths=(r"%ProgramFiles%\Wireshark\tshark.exe", "/usr/bin/tshark",
               "/usr/sbin/tshark"),
        priority=10,
        bindings=(
            ActionBinding(
                action="capture_pcap",
                argv=("tshark", "-i", "any", "-a", "duration:{duration_seconds}",
                      "-w", "{output}"),
                args=(("duration_seconds", ArgSpec("int", min=1, max=3600)),),
                mode="read", timeout=3605, requires_admin=False,
                notes=("产物写到受控目录（{output} 由适配器生成，不接受模型指定路径）；"
                       "Windows 上 -i any 可能不被支持，需人工确认接口号。"),
            ),
        ),
    ),

    "suricata": ToolSpec(
        key="suricata", name="Suricata", kind="ids",
        vendor="OISF", platforms=("linux", "darwin"),
        probes=("suricata",),
        paths=("/usr/bin/suricata", "/usr/sbin/suricata", "/opt/suricata/bin/suricata"),
        processes=("suricata",),
        priority=20,
        notes=("事件输出 eve.json，由 tools/suricata_bridge.py 与 raspi-ids/ 接入；"
               "本目录只做发现与能力标注，不直接绑动作。"),
    ),

    "clamav": ToolSpec(
        key="clamav", name="ClamAV", kind="av",
        vendor="Cisco Talos", platforms=("linux", "darwin", "win32"),
        probes=("clamscan", "clamdscan"),
        paths=("/usr/bin/clamscan", "/usr/local/bin/clamscan",
               r"%ProgramFiles%\ClamAV\clamscan.exe"),
        processes=("clamd",),
        priority=40,
        notes="可做只读扫描；不绑动作（其 --move 语义不等于我们的 quarantine_file 契约）。",
    ),

    "osquery": ToolSpec(
        key="osquery", name="osquery", kind="edr",
        vendor="osquery", platforms=("linux", "darwin", "win32"),
        probes=("osqueryi", "osqueryd"),
        paths=("/usr/bin/osqueryi", "/opt/osquery/osqueryi", r"%ProgramFiles%\osquery\osqueryi.exe"),
        processes=("osqueryd",),
        priority=40,
        notes=("SQL 查询能力可接入 query_logs，但查询串来自模型且可任意 → 不自动绑定；"
               "需要时用自定义适配器/MCP 服务器做白名单包装。"),
    ),

    "auditd": ToolSpec(
        key="auditd", name="auditd", kind="log",
        vendor="Linux Audit", platforms=("linux",),
        probes=("auditctl", "auditd"),
        paths=("/sbin/auditctl", "/usr/sbin/auditctl"),
        processes=("auditd",),
        notes="审计日志由 ausearch/aureport 消费，属检测侧数据源。",
    ),

    "tcpdump": ToolSpec(
        key="tcpdump", name="tcpdump", kind="dfir",
        vendor="tcpdump.org", platforms=("linux", "darwin"),
        probes=("tcpdump",),
        paths=("/usr/sbin/tcpdump", "/usr/bin/tcpdump"),
        priority=30,
        notes=("抓包可用，但 -G/-W 轮转语义与 capture_pcap 契约不一致 → 不自动绑定；"
               "优先用 tshark 绑定。"),
    ),

    # ======================= EDR / SIEM / DFIR（清单级） ======================= #

    "wazuh": ToolSpec(
        key="wazuh", name="Wazuh Agent", kind="siem",
        vendor="Wazuh", platforms=("linux", "win32", "darwin"),
        probes=("wazuh-agentd", "ossec-agentd", "wazuh-agent.exe"),
        paths=(r"%ProgramFiles(x86)%\ossec-agent\ossec-agent.exe", "/var/ossec/bin/wazuh-agentd"),
        processes=("wazuh-agentd", "wazuh-agent", "ossec-agent"),
        priority=50,
        notes="SIEM/EDR 侧；通过其 API/日志接入。",
    ),

    "elastic_agent": ToolSpec(
        key="elastic_agent", name="Elastic Agent", kind="siem",
        vendor="Elastic", platforms=("linux", "win32", "darwin"),
        probes=("elastic-agent", "elastic-agent.exe"),
        processes=("elastic-agent",),
        priority=50,
        notes="通过 Elastic 搜索 API 接入（可走 SOAR 适配器）。",
    ),

    "splunk": ToolSpec(
        key="splunk", name="Splunk Universal Forwarder", kind="siem",
        vendor="Splunk", platforms=("linux", "win32"),
        probes=("splunkd", "splunkd.exe"),
        paths=(r"%ProgramFiles%\Splunk\bin\splunkd.exe", "/opt/splunkforwarder/bin/splunkd"),
        processes=("splunkd",),
        priority=50,
        notes="通过 Splunk REST API 接入。",
    ),

    "velociraptor": ToolSpec(
        key="velociraptor", name="Velociraptor", kind="dfir",
        vendor="Rapid7", platforms=("linux", "win32", "darwin"),
        probes=("velociraptor", "velociraptor.exe"),
        processes=("velociraptor",),
        priority=50,
        notes="DFIR 采集与查询；可通过其 VQL/API 接入（建议做白名单包装）。",
    ),

    "crowdstrike": ToolSpec(
        key="crowdstrike", name="CrowdStrike Falcon", kind="edr",
        vendor="CrowdStrike", platforms=("linux", "win32", "darwin"),
        probes=("falconctl",),
        paths=(r"%ProgramFiles%\CrowdStrike\CSFalconService.exe",),
        processes=("csfalconservice", "falconctl"),
        priority=50,
        notes="云 API；通过 SOAR 适配器接入（api_key 走环境变量）。",
    ),

    "sentinelone": ToolSpec(
        key="sentinelone", name="SentinelOne", kind="edr",
        vendor="SentinelOne", platforms=("linux", "win32", "darwin"),
        probes=("sentinelctl", "SentinelAgent.exe"),
        processes=("sentinelagent", "sentinelone", "sentinelctl"),
        priority=50,
        notes="云 API；通过 SOAR 适配器接入。",
    ),

    "yara": ToolSpec(
        key="yara", name="YARA", kind="dfir",
        vendor="VirusTotal", platforms=("linux", "win32", "darwin"),
        probes=("yara", "yara64.exe", "yara.exe"),
        priority=60,
        notes="规则扫描可用于 analyze_payload 的静态分析（由 sandbox/ 的静态分析链路负责）。",
    ),

    "redis": ToolSpec(
        key="redis", name="Redis", kind="log",
        vendor="Redis", platforms=("linux", "win32", "darwin"),
        probes=("redis-server", "redis-cli"),
        paths=(r"%ProgramFiles%\Redis\redis-server.exe",),
        processes=("redis-server",),
        priority=80,
        notes="本项目的 raspi-ids 用 Redis 做传感器事件缓冲；tools/redis_lite.py 提供轻量实现。",
    ),
}


# --------------------------------------------------------------------------- #
#  查询辅助
# --------------------------------------------------------------------------- #

def get_tool(key: str) -> Optional[ToolSpec]:
    return TOOL_CATALOG.get(key)


def all_tools() -> List[ToolSpec]:
    return list(TOOL_CATALOG.values())


def tools_for_platform(platform_name: str) -> List[ToolSpec]:
    return [t for t in TOOL_CATALOG.values() if platform_name in t.platforms]


def bindings_for_action(action: str, platform_name: Optional[str] = None) -> List[Tuple[ToolSpec, ActionBinding]]:
    """列出能为某动作提供命令绑定的工具（按 priority 升序）。"""
    out: List[Tuple[ToolSpec, ActionBinding]] = []
    for t in TOOL_CATALOG.values():
        if platform_name and platform_name not in t.platforms:
            continue
        for b in t.bindings:
            if b.action == action:
                out.append((t, b))
    out.sort(key=lambda tb: (tb[0].priority, tb[0].key))
    return out


def catalog_problems() -> List[str]:
    """自检：目录自身的一致性（占位符 / 参数约束 / 动作名存在）。"""
    problems: List[str] = []
    try:
        from security.action_schema import ACTION_SPECS  # noqa: PLC0415
    except Exception as exc:  # noqa: BLE001
        return [f"无法导入 ACTION_SPECS: {exc}"]

    for key, tool in TOOL_CATALOG.items():
        if key != tool.key:
            problems.append(f"目录键 {key} 与 ToolSpec.key={tool.key} 不一致")
        if not tool.platforms:
            problems.append(f"{key}: platforms 为空")
        if not (tool.probes or tool.paths or tool.processes or tool.bindings):
            problems.append(f"{key}: 没有任何探测手段，永远检测不到")
        for b in tool.bindings:
            if b.action not in ACTION_SPECS:
                problems.append(f"{key}: 绑定的动作 {b.action} 不在 ACTION_SPECS 白名单内")
                continue
            spec = ACTION_SPECS[b.action]
            arg_names = set(b.arg_map)
            for arg in arg_names:
                if arg not in spec.required + spec.optional:
                    problems.append(f"{key}.{b.action}: 参数 {arg} 不在动作 schema 中")
            # 模板里出现的占位符必须都有约束（output 由适配器生成，属例外）
            for token in b.argv:
                for ph in _placeholders(token):
                    if ph == "output":
                        continue
                    if ph not in arg_names:
                        problems.append(f"{key}.{b.action}: 模板占位符 {{{ph}}} 没有 ArgSpec 约束")
            for name, aspec in b.args:
                if aspec.kind not in ARG_KINDS:
                    problems.append(f"{key}.{b.action}.{name}: 未知参数类型 {aspec.kind!r}")
    return problems


def _placeholders(token: str) -> List[str]:
    out: List[str] = []
    i = 0
    while True:
        s = token.find("{", i)
        if s < 0:
            break
        e = token.find("}", s)
        if e < 0:
            break
        name = token[s + 1:e]
        if name and name.replace("_", "").isalnum():
            out.append(name)
        i = e + 1
    return out
