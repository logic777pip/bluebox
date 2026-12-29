#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""taskhub/handlers.py — 任务类型 → bluebox 既有能力的映射。

只做参数校验 + 调用既有模块，不新增任何绕过 bluebox 安全闸门的执行路径。
写类任务（会改变主机状态的）标了 `write=True`，非本机来源默认禁止。
"""

from __future__ import annotations

import dataclasses
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]

__all__ = ["ParamError", "BlockedError", "UnknownKind", "TaskKind", "KINDS", "dispatch", "manifest"]


class ParamError(ValueError):
    """参数缺失或非法（→ 400）。"""


class BlockedError(RuntimeError):
    """bluebox 的闸门拒绝了该动作（→ 200 + status=blocked）。"""


class UnknownKind(Exception):
    """未知任务类型（→ 400）。"""


@dataclass
class TaskKind:
    name: str
    write: bool
    description: str
    fn: Callable[[Dict[str, Any], Dict[str, Any]], Any]


def _req_str(params: Dict[str, Any], key: str, maxlen: int = 1024) -> str:
    v = params.get(key)
    if not isinstance(v, str) or not v.strip():
        raise ParamError(f"缺少或非法的参数 {key}（需要非空字符串）")
    if len(v) > maxlen:
        raise ParamError(f"参数 {key} 过长（>{maxlen}）")
    return v.strip()


def _opt_str(params: Dict[str, Any], key: str, default: str = "", maxlen: int = 1024) -> str:
    v = params.get(key, default)
    if v is None:
        return default
    if not isinstance(v, str):
        raise ParamError(f"参数 {key} 需要字符串")
    if len(v) > maxlen:
        raise ParamError(f"参数 {key} 过长（>{maxlen}）")
    return v


def _opt_int(params: Dict[str, Any], key: str, default: int, lo: int, hi: int) -> int:
    v = params.get(key, default)
    if v is None:
        return default
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise ParamError(f"参数 {key} 需要整数")
    iv = int(v)
    if iv < lo or iv > hi:
        raise ParamError(f"参数 {key} 超出允许范围 [{lo}, {hi}]")
    return iv


def _opt_bool(params: Dict[str, Any], key: str, default: bool = False) -> bool:
    v = params.get(key, default)
    if isinstance(v, bool):
        return v
    if v in (0, 1, "0", "1", "true", "false"):
        return str(v).lower() in ("1", "true")
    raise ParamError(f"参数 {key} 需要布尔值")


def _opt_str_list(params: Dict[str, Any], key: str, max_items: int = 32) -> List[str]:
    v = params.get(key)
    if v is None:
        return []
    if not isinstance(v, list) or any(not isinstance(x, str) for x in v):
        raise ParamError(f"参数 {key} 需要字符串数组")
    if len(v) > max_items:
        raise ParamError(f"参数 {key} 元素过多（>{max_items}）")
    return [x for x in v if x.strip()]


def _jsonable(obj: Any) -> Any:
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {k: _jsonable(v) for k, v in dataclasses.asdict(obj).items()}
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_jsonable(x) for x in obj]
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)


# --------------------------------------------------------------------------- #
#  任务处理函数
# --------------------------------------------------------------------------- #

def h_status(params: Dict[str, Any], ctx: Dict[str, Any]) -> Any:
    from gui import core
    return core.status()


def h_search(params: Dict[str, Any], ctx: Dict[str, Any]) -> Any:
    from gui import core
    q = _req_str(params, "query", 256)
    kinds = _opt_str_list(params, "kinds") or None
    path = _opt_str(params, "path")
    limit = _opt_int(params, "limit", 10, 1, 50)
    fn = core.search_all
    try:
        return fn(q, kinds=kinds, path=path, limit=limit)
    except TypeError:
        return fn(q, kinds=kinds, path=path)


def h_read_report(params: Dict[str, Any], ctx: Dict[str, Any]) -> Any:
    from gui import core
    rel = _req_str(params, "path", 512)
    return core.read_report(rel)


def h_contain_block(params: Dict[str, Any], ctx: Dict[str, Any]) -> Any:
    from gui import core
    indicator = _req_str(params, "indicator", 256)
    ttl = _opt_int(params, "ttl_seconds", 3600, 60, 86400)
    reason = _opt_str(params, "reason", "oakridge task", 256)
    apply_now = _opt_bool(params, "apply_now", False)
    return core.containment_add(indicator, ttl_seconds=ttl, reason=reason, case_id=ctx.get("task_id", "oakridge"),
                                apply_now=apply_now)


def h_contain_unblock(params: Dict[str, Any], ctx: Dict[str, Any]) -> Any:
    from gui import core
    names = _opt_str_list(params, "names") or None
    return core.containment_remove(names)


def h_whitelist_add(params: Dict[str, Any], ctx: Dict[str, Any]) -> Any:
    from gui import core
    kind = _req_str(params, "kind", 64)
    value = _req_str(params, "value", 512)
    note = _opt_str(params, "note", "oakridge task", 256)
    ttl_days = _opt_int(params, "ttl_days", 0, 0, 3650)
    return core.whitelist_add(kind, value, note=note, ttl_days=ttl_days)


def h_whitelist_remove(params: Dict[str, Any], ctx: Dict[str, Any]) -> Any:
    from gui import core
    return core.whitelist_remove(_req_str(params, "kind", 64), _req_str(params, "value", 512))


def h_extract_payload(params: Dict[str, Any], ctx: Dict[str, Any]) -> Any:
    """把可疑样本只读提取到 vault（沙箱外只读拷贝 + 三哈希），不执行样本。"""
    from sandbox import sandboxie
    src = _req_str(params, "path", 4096)
    case_id = _opt_str(params, "case_id", ctx.get("task_id", ""), 128)
    res = sandboxie.extract_to_vault(src, case_id=case_id)
    return _jsonable(res)


def h_prepare_dynamic_analysis(params: Dict[str, Any], ctx: Dict[str, Any]) -> Any:
    """生成人工动态分析交接物（run_dynamic_analysis.cmd / HANDOFF.md / handoff.json）。不执行样本。"""
    from sandbox import dynamic_handoff
    case_id = _req_str(params, "case_id", 128)
    vault_path = _req_str(params, "vault_path", 4096)
    hashes = params.get("hashes") or {}
    if not isinstance(hashes, dict):
        raise ParamError("参数 hashes 需要对象")
    box_name = _opt_str(params, "box_name", "BlueTeamDynamic", 128)
    box_verified = _opt_bool(params, "box_verified", False)
    out_dir = _req_str(params, "out_dir", 4096) if params.get("out_dir") else str(
        PROJECT_ROOT / "logs" / "handoffs" / re.sub(r"[^A-Za-z0-9._-]", "_", case_id))
    res = dynamic_handoff.build_handoff(
        case_id, vault_path, hashes, out_dir,
        box_name=box_name, box_verified=box_verified,
        verify_note=_opt_str(params, "verify_note", "", 512),
    )
    return _jsonable(res)


def h_kape(params: Dict[str, Any], ctx: Dict[str, Any]) -> Any:
    from gui import core
    return core.kape_run(
        execute=_opt_bool(params, "execute", False),
        sim=_opt_bool(params, "sim", False),
        module=_opt_str(params, "module", "", 128),
        target=_opt_str(params, "target", "", 512),
    )


KINDS: Dict[str, TaskKind] = {}


def _reg(name: str, write: bool, desc: str, fn: Callable) -> None:
    KINDS[name] = TaskKind(name=name, write=write, description=desc, fn=fn)


_reg("status", False, "bluebox 状态摘要（只读）", h_status)
_reg("search", False, "全局日志/报告搜索（只读）", h_search)
_reg("read_report", False, "读取报告（只读）", h_read_report)
_reg("extract_payload", False, "把样本只读提取进 vault 并算哈希（不执行）", h_extract_payload)
_reg("prepare_dynamic_analysis", False, "生成动态分析人工交接物（不执行样本）", h_prepare_dynamic_analysis)
_reg("contain_block", True, "防火墙封禁（写：改变主机状态）", h_contain_block)
_reg("contain_unblock", True, "解除封禁（写）", h_contain_unblock)
_reg("whitelist_add", True, "加白名单（写）", h_whitelist_add)
_reg("whitelist_remove", True, "移出白名单（写）", h_whitelist_remove)
_reg("kape", True, "KAPE 采集（写：可能数百 MB；默认只出计划）", h_kape)


def manifest(cfg=None) -> Dict[str, Any]:
    allowed = None if (cfg is None or cfg.allowed_kinds is None) else set(cfg.allowed_kinds)
    out = []
    for k in KINDS.values():
        if allowed is not None and k.name not in allowed:
            continue
        out.append({"name": k.name, "write": k.write, "description": k.description})
    return {
        "service": "bluebox-taskhub",
        "protocol": "api/agent/v1",
        "kinds": out,
        "remote_write_allowed": bool(cfg.allow_remote_write) if cfg is not None else False,
    }


def dispatch(kind: str, params: Dict[str, Any], ctx: Dict[str, Any],
             *, cfg=None, mode: str = "local") -> Tuple[str, Any]:
    """执行一条任务，返回 (status, result)。status ∈ done / blocked / failed。"""
    spec = KINDS.get(kind)
    if spec is None:
        raise UnknownKind(kind)
    if cfg is not None and cfg.allowed_kinds is not None and kind not in cfg.allowed_kinds:
        raise BlockedError(f"任务类型 {kind} 不在 allowed_kinds 内")
    if mode != "local" and spec.write and cfg is not None and not cfg.allow_remote_write:
        raise BlockedError(f"非本机来源不允许写类任务 {kind}（allow_remote_write=false）")
    started = time.time()
    try:
        res = spec.fn(params or {}, ctx or {})
        if isinstance(res, dict) and set(res.keys()) >= {"status", "result"} and res.get("status") in ("done", "blocked", "failed"):
            status, result = res["status"], res["result"]
        else:
            status, result = "done", res
        result = _jsonable(result)
        if isinstance(result, dict):
            result.setdefault("elapsed_s", round(time.time() - started, 3))
        return status, result
    except ParamError:
        raise
    except BlockedError:
        raise
    except PermissionError as e:
        return "blocked", {"reason": f"permission: {e}"}
    except Exception as e:  # noqa: BLE001 — 任务失败要如实回报给编排层
        return "failed", {"error": f"{type(e).__name__}: {e}"}
