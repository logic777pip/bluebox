#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""deployment/provision.py — 部署档案（公司 / 学校 / 政务 / 分布式）与配置渲染。

为什么要有「档案」
------------------
同一套系统在四种组织里，**合规约束是不一样的**，不能靠运维记性：

  * 企业 SOC      —— 可接内网 SOAR、允许白名单 MCP / 外部 Agent / 云端情报
  * 学校          —— 学生数据不离校：关外部情报与 MCP，本地模型，保留 90 天
  * 政务（等保）  —— 纯内网、本地模型、**双人审批**、审计 >= 180 天、禁止外部集成
  * 分布式        —— 中心协调器 + 边缘节点；必须启用 mesh（断网续传 + 统一审批）

本文件做三件事：
  1. `render_node_config()`  —— 按档案生成一台主机的部署清单（agent/actions/mesh/audit）
  2. `validate_config()`     —— 拿档案的**硬约束**去校验一份实际配置，列出违规项
  3. `service_templates()`   —— 生成 systemd / Windows 计划任务模板

自检：python deployment/provision.py selftest
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

PROFILES_DIR = Path(__file__).resolve().parent / "profiles"

__all__ = [
    "PROFILES_DIR", "list_profiles", "load_profile", "render_node_config",
    "validate_config", "service_templates", "selftest",
]

_ALLOWED_LOCAL_BACKENDS = ("stub", "llamacpp", "ollama", "local")
_ALLOWED_INTEL_OFFLINE = ("mock", "")


# --------------------------------------------------------------------------- #
#  档案读写
# --------------------------------------------------------------------------- #

def _yaml_load(path: Path) -> Dict[str, Any]:
    import yaml  # noqa: PLC0415
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def list_profiles() -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    if not PROFILES_DIR.exists():
        return out
    for p in sorted(PROFILES_DIR.glob("*.yaml")):
        try:
            data = _yaml_load(p)
        except Exception:  # noqa: BLE001
            continue
        out.append({"name": str(data.get("name") or p.stem),
                    "label": str(data.get("label") or ""),
                    "summary": str(data.get("summary") or "").strip()})
    return out


def load_profile(name: str) -> Dict[str, Any]:
    path = PROFILES_DIR / f"{name}.yaml"
    if not path.exists():
        raise KeyError(f"未知部署档案: {name}（可用：{[p['name'] for p in list_profiles()]}）")
    data = _yaml_load(path)
    if not data.get("name"):
        data["name"] = name
    return data


# --------------------------------------------------------------------------- #
#  渲染
# --------------------------------------------------------------------------- #

def render_node_config(
    profile: Dict[str, Any],
    *,
    node_name: str,
    role: str = "node",
    coordinator_url: str = "",
    site: str = "",
    coordinator_key_env: str = "BT_ADMIN_KEY",
) -> Dict[str, Any]:
    """按档案生成一台主机的部署清单。"""
    cfg = copy.deepcopy(profile.get("presets") or {})
    cfg["deployment"] = {
        "profile": profile.get("name", ""),
        "label": profile.get("label", ""),
        "node_name": node_name,
        "role": role,
        "site": site,
        "rendered_at": datetime.now(timezone.utc).isoformat(),
    }
    mesh = cfg.setdefault("mesh", {})
    mesh["role"] = role
    mesh["node_name"] = node_name
    mesh["site"] = site
    if coordinator_url:
        mesh["coordinator_url"] = coordinator_url
    if role == "coordinator":
        mesh["enabled"] = True
    cfg.setdefault("integrations", {}).setdefault(
        "deployment", {"admin_key_env": coordinator_key_env})
    cfg.setdefault("audit", {})
    if profile.get("name"):
        cfg["audit"].setdefault("profile", profile["name"])
    return cfg


# --------------------------------------------------------------------------- #
#  校验
# --------------------------------------------------------------------------- #

def validate_config(profile: Dict[str, Any], config: Dict[str, Any]) -> List[str]:
    """用档案约束校验一份配置（`{"agent":…,"actions":…,"mesh":…,"integrations":…,"audit":…}`）。"""
    c = profile.get("constraints") or {}
    cfg = config or {}
    agent = cfg.get("agent") or {}
    actions = cfg.get("actions") or {}
    mesh = cfg.get("mesh") or {}
    integ = cfg.get("integrations") or {}
    audit = cfg.get("audit") or {}
    violations: List[str] = []

    # 1) 外部 MCP
    mcp_enabled = bool((integ.get("mcp") or {}).get("enabled")) or \
        bool((agent.get("mcp") or {}).get("enabled"))
    if c.get("external_mcp") == "deny" and mcp_enabled:
        violations.append("禁止外部 MCP：integrations.mcp.enabled / agent.mcp.enabled 必须为 false")
    elif c.get("external_mcp") == "allowlist" and mcp_enabled:
        servers = (integ.get("mcp") or {}).get("servers") or (agent.get("mcp") or {}).get("servers") or []
        for s in servers:
            if not (s.get("allowed_tools") or []):
                violations.append(f"MCP 服务器 {s.get('name')!r} 未配置 allowed_tools（默认拒绝即可，"
                                  f"但白名单必须显式声明）")

    # 2) 外部 Agent
    ext_enabled = bool((integ.get("external_agents") or {}).get("enabled")) or \
        bool((agent.get("peer_agents") or {}).get("enabled"))
    if c.get("allow_external_agents") == "deny" and ext_enabled:
        violations.append("禁止外部 Agent：integrations.external_agents.enabled / "
                          "agent.peer_agents.enabled 必须为 false")

    # 3) 云端情报
    providers = list(((agent.get("intel") or {}).get("providers")) or [])
    if c.get("cloud_intel") == "deny":
        bad = [p for p in providers if str(p) not in _ALLOWED_INTEL_OFFLINE]
        if bad:
            violations.append(f"禁止云端情报：intel.providers 只能使用离线 mock，当前含 {bad}")

    # 4) 本地模型
    if c.get("local_model_only"):
        backend = str(agent.get("backend") or "")
        if backend not in _ALLOWED_LOCAL_BACKENDS:
            violations.append(f"要求本地模型：agent.backend={backend!r} 不在 {_ALLOWED_LOCAL_BACKENDS}")

    # 5) 审计保留期
    retention = audit.get("retention_days")
    if retention is None:
        violations.append("未声明审计保留期：audit.retention_days 必须显式填写")
    else:
        try:
            if int(retention) < int(c.get("min_audit_retention_days", 0)):
                violations.append(f"审计保留期 {retention} 天不足档案要求 "
                                  f"{c.get('min_audit_retention_days')} 天")
        except (TypeError, ValueError):
            violations.append(f"audit.retention_days 非法: {retention!r}")

    # 6) 仿真回落
    if c.get("allow_sim_fallback") is False:
        if bool((actions.get("policy") or {}).get("allow_sim_fallback", True)):
            violations.append("生产档案禁止仿真回落：actions.policy.allow_sim_fallback 必须为 false")

    # 7) 保护对象
    if c.get("require_protected_assets"):
        pol = actions.get("policy") or {}
        if not (pol.get("protected_hosts") or []):
            violations.append("必须配置保护对象：actions.policy.protected_hosts 不能为空")

    # 8) 审批人数
    req_approvals = int(c.get("approvals_required", 1))
    mesh_enabled = bool(mesh.get("enabled"))
    eff = int(mesh.get("approvals_required", 1)) if mesh_enabled else 1
    if req_approvals >= 2:
        if not mesh_enabled:
            violations.append(f"需要 {req_approvals} 人审批：必须启用 mesh（本地执行器只支持单审批人）")
        elif eff < req_approvals:
            violations.append(f"mesh.approvals_required={eff} 小于档案要求的审批人数 {req_approvals}")

    # 9) mesh 必选
    if c.get("require_mesh") and not mesh_enabled:
        violations.append("该档案要求启用 mesh 多主机协作（mesh.enabled=true）")
    if mesh_enabled and not mesh.get("coordinator_url"):
        violations.append("mesh 已启用但缺少 coordinator_url")

    # 10) 严格阶段
    if c.get("strict_phase") is True:
        if not bool((actions.get("executor") or {}).get("strict_phase")):
            violations.append("该档案要求 actions.executor.strict_phase=true（严格 PDCERF 阶段）")

    return violations


def combine_configs(agent_cfg: Dict[str, Any], actions_cfg: Dict[str, Any],
                    mesh_cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """把仓库里实际的三份配置拼成校验用的统一结构。"""
    agent_cfg = agent_cfg or {}
    return {
        "agent": agent_cfg,
        "actions": actions_cfg or {},
        "mesh": mesh_cfg or {},
        "integrations": {
            "mcp": agent_cfg.get("mcp") or {},
            "external_agents": agent_cfg.get("peer_agents") or {},
        },
        "audit": {"retention_days": (agent_cfg.get("audit") or {}).get("retention_days")},
    }


# --------------------------------------------------------------------------- #
#  服务模板
# --------------------------------------------------------------------------- #

def service_templates(profile: Dict[str, Any], *, node_name: str, role: str,
                      python_exe: str = "python") -> Dict[str, str]:
    name = profile.get("name", "")
    if role == "coordinator":
        module = "mesh.cli"
        args = "serve --host 0.0.0.0 --port 8780 --state-dir logs/mesh"
    else:
        module = "mesh.cli"
        args = f"node --config configs/{node_name}/node.yaml"
    desc = f"Blue Team Agent ({role}) {node_name} [{name}]"

    systemd = "\n".join([
        "[Unit]",
        f"Description={desc}",
        "After=network-online.target",
        "Wants=network-online.target",
        "",
        "[Service]",
        "Type=simple",
        f"WorkingDirectory={PROJECT_ROOT}",
        "Environment=PYTHONUNBUFFERED=1",
        "Environment=PYTHONIOENCODING=utf-8",
        "# 密钥只从文件/环境读取，不写进 unit 文件",
        "Environment=BT_ADMIN_KEY_FILE=/etc/blue-team/admin.key",
        f"ExecStart={python_exe} -m {module} {args}",
        "Restart=on-failure",
        "RestartSec=5",
        "NoNewPrivileges=true",
        "PrivateTmp=true",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ])
    windows = (
        f'schtasks /Create /TN "BlueTeamAgent-{node_name}" /SC ONSTART /RU SYSTEM /F '
        f'/TR "\\"{python_exe}\\" -m {module} {args}"'
    )
    return {"systemd": systemd, "windows_task": windows}


# --------------------------------------------------------------------------- #
#  自检
# --------------------------------------------------------------------------- #

def selftest() -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    names = [p["name"] for p in list_profiles()]
    expected = {"company", "school", "government", "distributed"}
    add("profiles: 四个档案齐备", expected <= set(names), f"发现 {names}")

    renders: Dict[str, Dict[str, Any]] = {}
    for name in sorted(expected & set(names)):
        try:
            prof = load_profile(name)
            cfg = render_node_config(prof, node_name="node-01", role="node",
                                     coordinator_url="http://127.0.0.1:8780", site="site-a")
            renders[name] = (prof, cfg)  # type: ignore[assignment]
            bad = validate_config(prof, cfg)
            add(f"profile[{name}]: 渲染结果自身合规", not bad, "；".join(bad) or "无违规")
        except Exception as exc:  # noqa: BLE001
            add(f"profile[{name}]: 渲染/校验异常", False, f"{type(exc).__name__}: {exc}")

    if "government" in renders:
        prof, base = renders["government"]  # type: ignore[misc]
        # 负例 1：政府档案启用 MCP
        c = copy.deepcopy(base)
        c["integrations"]["mcp"] = {"enabled": True, "servers": [{"name": "x", "allowed_tools": ["a"]}]}
        v = validate_config(prof, c)
        add("negative: 政务档案启用 MCP 被检出", any("MCP" in x for x in v), "；".join(v))
        # 负例 2：云端情报
        c = copy.deepcopy(base)
        c["agent"]["intel"]["providers"] = ["virustotal"]
        v = validate_config(prof, c)
        add("negative: 政务档案启用云端情报被检出", any("云端情报" in x for x in v), "；".join(v))
        # 负例 3：本地模型
        c = copy.deepcopy(base)
        c["agent"]["backend"] = "openai"
        v = validate_config(prof, c)
        add("negative: 政务档案非本地后端被检出", any("本地模型" in x for x in v), "；".join(v))
        # 负例 4：双人审批缺失
        c = copy.deepcopy(base)
        c["mesh"]["approvals_required"] = 1
        v = validate_config(prof, c)
        add("negative: 政务档案审批人数不足被检出", any("审批" in x for x in v), "；".join(v))
        # 负例 5：关闭 mesh
        c = copy.deepcopy(base)
        c["mesh"]["enabled"] = False
        v = validate_config(prof, c)
        add("negative: 政务档案关闭 mesh 被检出", any("mesh" in x for x in v), "；".join(v))
        # 负例 6：严格阶段
        c = copy.deepcopy(base)
        c["actions"]["executor"]["strict_phase"] = False
        v = validate_config(prof, c)
        add("negative: 政务档案 strict_phase 关闭被检出", any("strict_phase" in x for x in v),
            "；".join(v))

    if "school" in renders:
        prof, base = renders["school"]  # type: ignore[misc]
        c = copy.deepcopy(base)
        c["audit"]["retention_days"] = 30
        v = validate_config(prof, c)
        add("negative: 学校档案审计保留期不足被检出", any("保留期" in x for x in v), "；".join(v))

        c = copy.deepcopy(base)
        c["actions"]["policy"]["allow_sim_fallback"] = True
        v = validate_config(prof, c)
        add("negative: 仿真回落被检出", any("仿真" in x for x in v), "；".join(v))

        c = copy.deepcopy(base)
        c["actions"]["policy"]["protected_hosts"] = []
        v = validate_config(prof, c)
        add("negative: 缺少保护对象被检出", any("保护对象" in x for x in v), "；".join(v))

    if "distributed" in renders:
        prof, base = renders["distributed"]  # type: ignore[misc]
        c = copy.deepcopy(base)
        c["mesh"]["enabled"] = False
        v = validate_config(prof, c)
        add("negative: 分布式档案关闭 mesh 被检出", any("mesh" in x for x in v), "；".join(v))

    # 服务模板
    if "company" in renders:
        prof = renders["company"][0]  # type: ignore[index]
        t = service_templates(prof, node_name="web-01", role="node")
        add("service: systemd 模板生成", "ExecStart=" in t["systemd"] and "mesh.cli node" in t["systemd"],
            t["systemd"].splitlines()[10] if len(t["systemd"].splitlines()) > 10 else "")
        t2 = service_templates(prof, node_name="soc-01", role="coordinator")
        add("service: coordinator 模板生成", "mesh.cli serve" in t2["systemd"],
            "Windows 任务命令已生成" if "schtasks" in t2["windows_task"] else "")

    passed = sum(1 for c in checks if c["ok"])
    failed = sum(1 for c in checks if not c["ok"])
    return {"passed": passed, "failed": failed, "total": len(checks), "checks": checks}


# --------------------------------------------------------------------------- #
#  CLI
# --------------------------------------------------------------------------- #

def _print_checks(result: Dict[str, Any]) -> None:
    for c in result["checks"]:
        print(f"[{'PASS' if c['ok'] else 'FAIL'}] {c['name']}")
        if c["detail"]:
            print(f"        {c['detail']}")
    print(f"\n通过 {result['passed']} / 失败 {result['failed']} / 共 {result['total']}")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="部署档案与配置渲染/校验")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="列出档案")

    p = sub.add_parser("show", help="显示档案详情")
    p.add_argument("name")

    p = sub.add_parser("render", help="按档案渲染节点部署清单")
    p.add_argument("name")
    p.add_argument("--node", default="node-01")
    p.add_argument("--role", default="node", choices=["node", "coordinator"])
    p.add_argument("--coordinator", default="http://127.0.0.1:8780")
    p.add_argument("--site", default="")
    p.add_argument("--out", default="")

    p = sub.add_parser("check", help="用档案约束校验现有配置")
    p.add_argument("name")
    p.add_argument("--agent-config", default="agent/config.yaml")
    p.add_argument("--actions-config", default="actions/config.yaml")
    p.add_argument("--mesh-config", default="")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default="")

    p = sub.add_parser("service", help="生成服务模板")
    p.add_argument("name")
    p.add_argument("--node", default="node-01")
    p.add_argument("--role", default="node", choices=["node", "coordinator"])
    p.add_argument("--python", default="python")
    p.add_argument("--out", default="")

    p = sub.add_parser("selftest", help="运行自检")
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default="")

    args = ap.parse_args(argv)

    def emit(text: str, out: str) -> None:
        if out:
            p = Path(out)
            if not p.is_absolute():
                p = PROJECT_ROOT / p
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"已写入 {p}")
        else:
            print(text)

    if args.cmd == "list":
        for p in list_profiles():
            print(f"- {p['name']}: {p['label']}")
            print(f"    {p['summary']}")
        return 0

    if args.cmd == "show":
        import yaml  # noqa: PLC0415
        print(yaml.safe_dump(load_profile(args.name), allow_unicode=True, sort_keys=False))
        return 0

    if args.cmd == "render":
        import yaml  # noqa: PLC0415
        prof = load_profile(args.name)
        cfg = render_node_config(prof, node_name=args.node, role=args.role,
                                 coordinator_url=args.coordinator, site=args.site)
        bad = validate_config(prof, cfg)
        text = yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False)
        emit(text, args.out)
        if bad:
            print("\n⚠ 渲染结果未通过档案校验：", file=sys.stderr)
            for v in bad:
                print("  -", v, file=sys.stderr)
            return 1
        print("✓ 渲染结果通过档案校验", file=sys.stderr)
        return 0

    if args.cmd == "check":
        import yaml  # noqa: PLC0415
        prof = load_profile(args.name)

        def _load(rel: str) -> Dict[str, Any]:
            if not rel:
                return {}
            p = Path(rel)
            if not p.is_absolute():
                p = PROJECT_ROOT / p
            if not p.exists() or p.is_dir():
                return {}
            return yaml.safe_load(p.read_text(encoding="utf-8")) or {}

        combined = combine_configs(_load(args.agent_config), _load(args.actions_config),
                                   _load(args.mesh_config))
        v = validate_config(prof, combined)
        if args.json:
            emit(json.dumps({"profile": args.name, "violations": v}, ensure_ascii=False, indent=2),
                 args.out)
        elif v:
            lines = [f"档案 {args.name} 校验：{len(v)} 项违规"] + [f"  - {x}" for x in v]
            emit("\n".join(lines), args.out)
        else:
            emit(f"档案 {args.name} 校验：通过", args.out)
        return 0 if not v else 1

    if args.cmd == "service":
        prof = load_profile(args.name)
        t = service_templates(prof, node_name=args.node, role=args.role, python_exe=args.python)
        text = f"# systemd: /etc/systemd/system/blue-team-{args.node}.service\n{t['systemd']}\n" \
               f"# Windows（管理员 cmd）:\n{t['windows_task']}\n"
        emit(text, args.out)
        return 0

    if args.cmd == "selftest":
        res = selftest()
        if args.json:
            emit(json.dumps(res, ensure_ascii=False, indent=2), args.out)
        else:
            if args.out:
                import io
                import contextlib
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    _print_checks(res)
                emit(buf.getvalue(), args.out)
            else:
                _print_checks(res)
        return 0 if res["failed"] == 0 else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
