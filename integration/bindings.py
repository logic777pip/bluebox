#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""integration/bindings.py — 把「发现到的安全工具」变成可执行的 PDCERF 适配器。

这是「自动检测已有安全工具并应用使用」的落地层：

    discovery.py  找工具（who）
        ↓
    catalog.py    查能力（what）
        ↓
    bindings.py   生成 argv 模板 + 严格参数校验 + 执行（how）
        ↓
    actions/executor.py  的 `discovered` 适配器

安全模型（与 security/SECURITY_RULES.md 对齐）
---------------------------------------------
* **参数强类型**：占位符只能取 `ip` / `int` / `port` / `id` / `enum` / `path`，
  由 `validate_arg` 做白名单校验；模型给的自由文本永远进不了命令行。
* **不做 shell 拼接**：`subprocess.run(argv, shell=False)`，argv 是列表。
* **目标主机校验**：`host_id` 必须是本机（或配置里的别名），否则拒绝 ——
  多主机场景下把任务路由到错误节点会导致"在 A 上封 B"的静默错位。
* **管理员校验**：需要管理员的绑定在非管理员下直接失败，不尝试"降级执行"。
* **诚实标注**：ttl_seconds 在这类绑定里**不会自动过期**，结果里明确写出 ——
  不能让调用方以为带了 TTL 就安全。
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from integration.catalog import (  # noqa: E402
    ActionBinding,
    ArgSpec,
    TOOL_CATALOG,
    bindings_for_action,
    get_tool,
)
from security.action_schema import Action  # noqa: E402
from security.sanitize import get_logger, mask_text  # noqa: E402

from actions.adapters.base import (  # noqa: E402
    Adapter,
    STATUS_FAILED,
    STATUS_OK,
    ToolContext,
    ToolResult,
)

LOG = get_logger("integration.bindings")

__all__ = [
    "BindingError",
    "CommandBinding",
    "validate_arg",
    "bindings_from_inventory",
    "build_argv",
    "is_admin",
    "default_local_hostnames",
    "DiscoveredCommandsAdapter",
    "build_adapter_from_config",
    "apply_inventory_to_actions_config",
    "DEFAULT_INVENTORY_REL",
]

DEFAULT_INVENTORY_REL = "logs/security_tools_inventory.json"

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-]{0,127}$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,253}$")


class BindingError(ValueError):
    """动作参数不满足命令行绑定的约束。"""


@dataclass(frozen=True)
class CommandBinding:
    """一条可执行绑定：工具 + 动作 + argv 模板 + 参数约束。"""

    tool_key: str
    tool_name: str
    executable: str
    action: str
    argv_template: Tuple[str, ...]
    args: Tuple[Tuple[str, ArgSpec], ...] = ()
    guards: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()
    mode: str = "write"
    timeout: int = 30
    requires_admin: bool = False
    priority: int = 100
    notes: str = ""

    @property
    def arg_map(self) -> Dict[str, ArgSpec]:
        return dict(self.args)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_key": self.tool_key, "tool_name": self.tool_name,
            "executable": self.executable, "action": self.action,
            "argv_template": list(self.argv_template),
            "args": {k: v.__dict__ for k, v in self.args},
            "guards": {k: list(v) for k, v in self.guards},
            "mode": self.mode, "timeout": self.timeout,
            "requires_admin": self.requires_admin, "priority": self.priority,
            "notes": self.notes,
        }


# --------------------------------------------------------------------------- #
#  参数校验
# --------------------------------------------------------------------------- #

def validate_arg(spec: ArgSpec, value: Any, name: str = "arg") -> str:
    """按 ArgSpec 做严格校验并返回字符串形式（可安全放进 argv）。"""
    text = str(value).strip()
    if spec.kind == "ip":
        try:
            ip = ipaddress.ip_address(text)
        except ValueError as exc:
            raise BindingError(f"{name} 不是合法 IP: {value!r}") from exc
        return str(ip)
    if spec.kind == "int":
        try:
            num = int(text)
        except (TypeError, ValueError) as exc:
            raise BindingError(f"{name} 必须是整数，收到 {value!r}") from exc
        if spec.min and num < spec.min:
            raise BindingError(f"{name}={num} 小于下限 {spec.min}")
        if spec.max and num > spec.max:
            raise BindingError(f"{name}={num} 超过上限 {spec.max}")
        return str(num)
    if spec.kind == "port":
        try:
            port = int(text)
        except (TypeError, ValueError) as exc:
            raise BindingError(f"{name} 必须是端口号，收到 {value!r}") from exc
        if not (1 <= port <= 65535):
            raise BindingError(f"{name}={port} 不是合法端口")
        return str(port)
    if spec.kind == "id":
        if not _ID_RE.match(text):
            raise BindingError(f"{name} 含非法字符: {text!r}")
        return text
    if spec.kind == "enum":
        low = text.lower()
        if low not in {c.lower() for c in spec.choices}:
            raise BindingError(f"{name} 只能取 {spec.choices}，收到 {value!r}")
        return low
    if spec.kind == "path":
        if not text or "\x00" in text or len(text) > 512:
            raise BindingError(f"{name} 路径长度/字符非法")
        if text.startswith("-"):
            raise BindingError(f"{name} 路径不能以 '-' 开头（防参数注入）: {text!r}")
        if ".." in Path(text).parts:
            raise BindingError(f"{name} 路径含目录穿越: {text!r}")
        return text
    raise BindingError(f"未知参数类型 {spec.kind!r}")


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


def default_local_hostnames() -> Set[str]:
    names = {"localhost", "local", "本机", "本主机"}
    try:
        h = socket.gethostname().lower()
        if h:
            names.add(h)
            names.add(h.split(".")[0])
    except Exception:  # noqa: BLE001
        pass
    return names


def build_argv(
    binding: CommandBinding,
    action_args: Dict[str, Any],
    *,
    extra: Optional[Dict[str, Any]] = None,
    local_hostnames: Optional[Iterable[str]] = None,
) -> List[str]:
    """把动作参数校验后填进 argv 模板。任何不合规 → BindingError。"""
    extra = extra or {}
    args = dict(action_args)

    if binding.guards:
        for name, allowed in binding.guards:
            if name in args:
                val = str(args[name]).lower()
                if val not in {str(a).lower() for a in allowed}:
                    raise BindingError(
                        f"{binding.tool_name} 不支持 {name}={args[name]!r}（只接受 {allowed}）"
                    )

    if "host_id" in args and local_hostnames is not None:
        local = {str(h).lower() for h in local_hostnames}
        target = str(args["host_id"]).lower()
        if target not in local:
            raise BindingError(
                f"目标主机 {target!r} 不是本机（本机别名: {sorted(local)}）；"
                f"该动作只能在本机执行，请把任务路由到对应节点"
            )

    checked: Dict[str, str] = {}
    for name, spec in binding.args:
        if name not in args:
            raise BindingError(f"{binding.tool_name} 绑定 {binding.action} 缺少参数 {name}")
        checked[name] = validate_arg(spec, args[name], name)

    argv: List[str] = []
    for token in binding.argv_template:
        out = token
        for ph in _placeholders(token):
            if ph in checked:
                val = checked[ph]
            elif ph in extra:
                val = str(extra[ph])
            else:
                raise BindingError(f"模板占位符 {{{ph}}} 没有取值（绑定配置错误）")
            out = out.replace("{" + ph + "}", val)
        argv.append(out)
    return argv


def is_admin() -> bool:
    """当前进程是否具备管理员/root 权限。"""
    try:
        if sys.platform == "win32":
            import ctypes  # noqa: PLC0415
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        return False


# --------------------------------------------------------------------------- #
#  从清单生成绑定
# --------------------------------------------------------------------------- #

def bindings_from_inventory(inventory: Optional[Dict[str, Any]]) -> List[CommandBinding]:
    """把发现清单转换为命令行绑定列表。没有可执行文件的工具不生成绑定。"""
    if not inventory:
        return []
    out: List[CommandBinding] = []
    for tool in inventory.get("tools") or []:
        if not isinstance(tool, dict):
            continue
        exe = str(tool.get("executable") or "")
        if not exe:
            continue
        spec = get_tool(str(tool.get("key") or ""))
        if spec is None or not spec.bindings:
            continue
        for b in spec.bindings:
            argv = (exe, *b.argv[1:]) if b.argv else (exe,)
            out.append(CommandBinding(
                tool_key=spec.key, tool_name=spec.name, executable=exe,
                action=b.action, argv_template=argv, args=b.args, guards=b.guards,
                mode=b.mode, timeout=b.timeout, requires_admin=b.requires_admin,
                priority=spec.priority, notes=b.notes or spec.notes,
            ))
    out.sort(key=lambda cb: (cb.priority, cb.tool_key, cb.action))
    return out


# --------------------------------------------------------------------------- #
#  适配器
# --------------------------------------------------------------------------- #

class DiscoveredCommandsAdapter(Adapter):
    """把发现到的安全工具暴露为 PDCERF 动作适配器。"""

    name = "discovered"
    real_effects = True

    def __init__(
        self,
        bindings: Sequence[CommandBinding],
        *,
        enabled: bool = True,
        local_hostnames: Optional[Iterable[str]] = None,
        output_dir: Optional[Path] = None,
        dry_run: bool = False,
        env: Optional[Dict[str, str]] = None,
    ) -> None:
        self.bindings: List[CommandBinding] = sorted(
            bindings, key=lambda b: (b.priority, b.tool_key, b.action))
        self.enabled = bool(enabled)
        hosts = [str(h) for h in local_hostnames] if local_hostnames is not None else []
        self.local_hostnames: Set[str] = ({h.lower() for h in hosts} if hosts
                                          else default_local_hostnames())
        self.output_dir = Path(output_dir) if output_dir else (PROJECT_ROOT / "logs" / "toolbox" / "pcap")
        self.dry_run = bool(dry_run)
        self.env = env

    # -- Adapter 接口 -- #
    def capabilities(self) -> Set[str]:
        return {b.action for b in self.bindings}

    def health(self) -> Tuple[bool, str]:
        if not self.enabled:
            return False, "未启用（actions/config.yaml: adapters.discovered.enabled=false）"
        if not self.bindings:
            return False, ("没有可绑定的安全工具：先运行 "
                           "python -m integration.cli discover --save")
        tools = sorted({b.tool_key for b in self.bindings})
        return True, f"{len(self.bindings)} 条绑定 / {len(tools)} 个工具：{', '.join(tools)}"

    def _pick(self, action_name: str) -> Optional[CommandBinding]:
        for b in self.bindings:
            if b.action == action_name:
                return b
        return None

    def _output_path(self, binding: CommandBinding) -> Path:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        host = re.sub(r"[^A-Za-z0-9._-]", "_", socket.gethostname() or "host")
        return (self.output_dir / f"{binding.action}-{host}-{int(time.time())}.pcap").resolve()

    def execute(self, action: Action, ctx: ToolContext) -> ToolResult:
        binding = self._pick(action.name)
        if binding is None:
            return ToolResult.failed(
                action.name, self.name,
                f"没有为 {action.name} 绑定任何工具（可用: {sorted(self.capabilities())}）")

        if binding.requires_admin and not is_admin():
            return ToolResult.failed(
                action.name, self.name,
                f"{binding.tool_name} 需要管理员/root 权限；当前进程权限不足，拒绝执行")

        extra: Dict[str, Any] = {}
        joined = " ".join(binding.argv_template)
        if "{output}" in joined:
            extra["output"] = str(self._output_path(binding))

        try:
            argv = build_argv(binding, action.args, extra=extra,
                              local_hostnames=self.local_hostnames)
        except BindingError as exc:
            return ToolResult.failed(action.name, self.name, str(exc))

        plan = " ".join(mask_text(a) for a in argv)
        if self.dry_run or ctx.dry_run:
            return ToolResult.planned(action.name, self.name, plan,
                                      tool=binding.tool_key, argv=argv,
                                      ttl_enforced=False)

        t0 = time.time()
        try:
            proc = subprocess.run(  # noqa: S603 — argv 列表 + shell=False + 参数已白名单校验
                argv, capture_output=True, text=True, timeout=binding.timeout,
                shell=False, encoding="utf-8", errors="replace",
                env=self.env if self.env is not None else os.environ.copy(),
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                ok=False, action=action.name, adapter=self.name, status=STATUS_FAILED,
                error=f"{binding.tool_name} 超时（{binding.timeout}s）",
                observations=f"[{binding.tool_name}] 执行超时，可能未生效；请人工确认系统状态",
                latency_ms=int((time.time() - t0) * 1000),
            )
        except OSError as exc:
            return ToolResult.failed(action.name, self.name,
                                     f"无法执行 {binding.executable}: {exc}")

        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()
        ok = proc.returncode == 0
        notes: List[str] = []
        if action.args.get("ttl_seconds"):
            notes.append("该工具绑定无法自动过期：ttl_seconds 未被强制执行，需回收任务清理")
        if binding.notes:
            notes.append(binding.notes)

        text = (stdout or stderr or "(无输出)")
        obs = f"[{binding.tool_name}] rc={proc.returncode} {mask_text(text[-1200:])}"
        if notes:
            obs += " ｜ 注：" + "；".join(notes)
        return ToolResult(
            ok=ok, action=action.name, adapter=self.name,
            status=STATUS_OK if ok else STATUS_FAILED,
            output={
                "tool": binding.tool_key, "tool_name": binding.tool_name,
                "argv": argv, "returncode": proc.returncode,
                "stdout_tail": stdout[-2000:], "stderr_tail": stderr[-1000:],
                "ttl_enforced": False, "notes": notes,
            },
            observations=obs,
            error="" if ok else f"{binding.tool_name} 返回码 {proc.returncode}",
            latency_ms=int((time.time() - t0) * 1000),
        )


# --------------------------------------------------------------------------- #
#  配置接线
# --------------------------------------------------------------------------- #

def build_adapter_from_config(cfg: Dict[str, Any], project_root: Optional[Path] = None) -> DiscoveredCommandsAdapter:
    """从 `actions/config.yaml` 的 `adapters.discovered` 段构建适配器。"""
    from integration.discovery import detect_tools, build_inventory, load_inventory  # noqa: PLC0415

    root = Path(project_root) if project_root else PROJECT_ROOT
    cfg = cfg or {}
    enabled = bool(cfg.get("enabled", False))
    inv_rel = str(cfg.get("inventory_path") or DEFAULT_INVENTORY_REL)
    inv_path = Path(inv_rel) if Path(inv_rel).is_absolute() else (root / inv_rel)
    inv = load_inventory(inv_path)
    if inv is None and bool(cfg.get("auto_discover", True)):
        inv = build_inventory(detect_tools(with_version=False))
        LOG.info("未找到工具清单，已自动探测：%d 个工具", inv.get("count", 0))
    bindings = bindings_from_inventory(inv)

    local_hosts = cfg.get("local_hostnames")
    if not local_hosts:
        local_hosts = sorted(default_local_hostnames())
    out_dir = cfg.get("output_dir") or "logs/toolbox/pcap"
    out_path = Path(out_dir) if Path(out_dir).is_absolute() else (root / out_dir)
    return DiscoveredCommandsAdapter(
        bindings, enabled=enabled, local_hostnames=local_hosts,
        output_dir=out_path, dry_run=bool(cfg.get("dry_run", False)),
    )


def apply_inventory_to_actions_config(
    config: Dict[str, Any],
    inventory: Optional[Dict[str, Any]],
) -> Tuple[Dict[str, Any], List[str]]:
    """把发现结果应用到 actions 配置（返回新配置与变更说明）。

    * 发现到 KAPE → 打开 `adapters.kape.enabled` 并填入 exe_path
    * 发现有可绑定工具 → 把 `discovered` 插入 order（位于 soar/kape 之后、占位/仿真之前）
    """
    import copy  # noqa: PLC0415
    new_cfg = copy.deepcopy(config or {})
    adapters = new_cfg.setdefault("adapters", {})
    changes: List[str] = []
    tools = {t.get("key"): t for t in ((inventory or {}).get("tools") or []) if isinstance(t, dict)}

    kape = tools.get("kape")
    if kape and kape.get("executable"):
        kape_cfg = adapters.setdefault("kape", {})
        if not kape_cfg.get("enabled"):
            kape_cfg["enabled"] = True
            changes.append(f"kape.enabled: false → true（{kape['executable']}）")
        if kape_cfg.get("exe_path") != kape["executable"]:
            kape_cfg["exe_path"] = kape["executable"]
            changes.append(f"kape.exe_path = {kape['executable']}")

    if bindings_from_inventory(inventory):
        order = list(adapters.get("order") or [])
        if "discovered" not in order:
            # 排在真实工具（soar/kape）之后、占位与仿真之前
            idx = len(order)
            for anchor in ("containment_placeholder", "filesystem", "sim"):
                if anchor in order:
                    idx = order.index(anchor)
                    break
            order.insert(idx, "discovered")
            adapters["order"] = order
            changes.append(f"adapters.order 插入 discovered（位置 {idx}）")
        disc = adapters.setdefault("discovered", {})
        if not disc.get("enabled"):
            disc["enabled"] = True
            changes.append("discovered.enabled: false → true")
        disc.setdefault("inventory_path", DEFAULT_INVENTORY_REL)
    return new_cfg, changes
