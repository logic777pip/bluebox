#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""firewall/manager.py — 封禁管理器（策略层）。

职责（把「接口后端」变成「能自动封禁的系统」）：
  * **高置信自动封禁**：`auto_block=true` 且 `score >= min_score` 才下规则；
    低分/未开启自动封禁时**不发请求**（返回 ok=False + 说明，绝不假装封了）。
  * **同目标累积**：单条不足门槛时，同一目标的多个不同规则在窗口内叠加到门槛也封
    （同规则重复只计一次；`cumulate: false` 可关）。
  * **TTL**：每次封禁都有过期时间（默认 default_ttl，上限 max_ttl）；
    `expire_due()` 把到期的逐条 `backend.remove()` 掉 —— 「封禁可收回」。
  * **回滚**：`unblock(<key|handle>)` 立刻撤销。
  * **审计**：每次 add/remove 落 `logs/firewall/block_audit.jsonl`（含来源/分值/原因）。
  * **持久化**：`logs/firewall/blocks.json` 记活动的封禁（重启后仍能续期/过期）。
  * **保护对象**：`protected_ips` 永不封；`validate_spec` 还会拒绝回环/组播/未指定地址。
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from firewall.base import (BlockResult, BlockSpec, FirewallBackend, encode_spec_handle,
                           make_backend, validate_spec)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "config.yaml"

__all__ = ["BlockManager", "load_config"]


def load_config(path: Optional[str] = None) -> Dict[str, Any]:
    p = Path(path) if path else DEFAULT_CONFIG_PATH
    try:
        import yaml  # noqa: PLC0415
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001
        raw = {}
    return raw if isinstance(raw, dict) else {}


def _abs(path: str) -> Path:
    p = Path(path)
    return p if p.is_absolute() else (PROJECT_ROOT / p)


class BlockManager:
    def __init__(self, cfg: Optional[Dict[str, Any]] = None, *,
                 backend: Optional[FirewallBackend] = None,
                 root: Optional[Path] = None) -> None:
        self.cfg = dict(cfg) if cfg is not None else load_config()
        self.root = Path(root) if root else PROJECT_ROOT
        self.backend_name = str(self.cfg.get("backend") or "plan").strip().lower()
        if self.backend_name == "auto":
            self.backend_name = "netsh" if os.name == "nt" else "iptables"
        if backend is not None:
            self.backend = backend
        else:
            sub = (self.cfg.get("backends") or {}).get(self.backend_name) or {}
            self.backend = make_backend(self.backend_name, sub)
        self.auto_block = bool(self.cfg.get("auto_block", False))
        self.min_score = int(self.cfg.get("min_score", 60))
        self.default_ttl = int(self.cfg.get("default_ttl_seconds", 3600))
        self.max_ttl = int(self.cfg.get("max_ttl_seconds", 86400))
        self.max_active = int(self.cfg.get("max_active_rules", 500))
        self.protected_ips = {str(x) for x in (self.cfg.get("protected_ips") or [])}
        base = self.root
        sp = Path(str(self.cfg.get("state_path") or "logs/firewall/blocks.json"))
        self.state_path = sp if sp.is_absolute() else (base / sp)
        ap = Path(str(self.cfg.get("audit_path") or "logs/firewall/block_audit.jsonl"))
        self.audit_path = ap if ap.is_absolute() else (base / ap)
        self._active: Dict[str, Dict[str, Any]] = {}
        # 同目标累积打分（单条检出不达门槛、但多条弱规则叠加够门槛时也能封）
        self.cumulate = bool(self.cfg.get("cumulate", True))
        self.cumulate_window = float(self.cfg.get("cumulate_window_seconds", 900))
        self._accum: Dict[str, Dict[str, Any]] = {}
        # 封禁成功时回调（用于把 action 广播给 P2P 等）；source=='p2p' 时不回调（防循环）
        self.on_block: Any = None
        self._load_state()

    # ------------------------------------------------------------------ #
    #  持久化 / 审计
    # ------------------------------------------------------------------ #
    def _load_state(self) -> None:
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            act = raw.get("active") if isinstance(raw, dict) else None
            if isinstance(act, dict):
                self._active = act
        except Exception:  # noqa: BLE001
            self._active = {}

    def _save_state(self) -> None:
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(
                json.dumps({"updated": time.time(), "backend": self.backend_name,
                            "active": self._active}, ensure_ascii=False, indent=1),
                encoding="utf-8")
        except OSError:
            pass

    def _audit(self, rec: Dict[str, Any]) -> None:
        try:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError:
            pass

    # ------------------------------------------------------------------ #
    #  封禁 / 解封
    # ------------------------------------------------------------------ #
    def block(self, ip: str = "", *, domain: str = "", reason: str = "",
              ttl_seconds: Optional[int] = None, score: int = 0,
              source: str = "manual", direction: str = "outbound",
              port: int = 0, proto: str = "any", ref: str = "",
              force: bool = False) -> BlockResult:
        """封禁一个 IP / 域名。策略不通过时**不下任何规则**。"""
        try:
            spec = validate_spec(BlockSpec(ip=ip, domain=domain, direction=direction,
                                           port=port, proto=proto, reason=reason,
                                           ref=ref, source=source))
        except ValueError as exc:
            return BlockResult(ok=False, action="add", backend=self.backend.name, detail=str(exc))

        if spec.ip and spec.ip in self.protected_ips:
            return BlockResult(ok=False, action="add", backend=self.backend.name,
                               detail=f"{spec.ip} 在 protected_ips 里（保护对象，拒绝封禁）")

        if not force:
            if not self.auto_block:
                return BlockResult(ok=False, action="add", backend=self.backend.name,
                                   detail="auto_block=false：未开启自动封禁（需要 force 或开配置）")
            if int(score) < self.min_score:
                return BlockResult(ok=False, action="add", backend=self.backend.name,
                                   detail=f"分值 {score} < 门槛 {self.min_score}：不够高置信，不自动封禁")

        ttl = int(ttl_seconds) if ttl_seconds else self.default_ttl
        ttl = max(30, min(int(ttl), self.max_ttl))

        key = spec.key()
        now = time.time()
        cur = self._active.get(key)
        if cur:
            # 已有有效封禁 → 续期（幂等），不重复下规则
            cur["expires_at"] = now + ttl
            self._save_state()
            self._audit({"ts": now, "action": "renew", "key": key, "handle": cur.get("handle"),
                         "backend": self.backend.name, "ttl": ttl, "score": score,
                         "source": source, "reason": reason})
            return BlockResult(ok=True, action="add", backend=self.backend.name,
                               handle=str(cur.get("handle") or ""),
                               detail=f"已在封禁中，已续期 {ttl}s")

        if len(self._active) >= self.max_active:
            return BlockResult(ok=False, action="add", backend=self.backend.name,
                               detail=f"活跃规则数已达上限 {self.max_active}，拒绝新增（先 expire/unblock）")

        res = self.backend.add(spec)
        if not res.ok:
            self._audit({"ts": now, "action": "add", "key": key, "backend": self.backend.name,
                         "ok": False, "detail": res.detail, "score": score,
                         "source": source, "reason": reason})
            return res

        handle = res.handle or (encode_spec_handle(spec))
        self._active[key] = {
            "key": key, "handle": handle, "spec": spec.to_dict(),
            "created_at": now, "expires_at": now + ttl,
            "score": int(score), "source": source, "reason": reason,
        }
        self._save_state()
        self._audit({"ts": now, "action": "add", "key": key, "handle": handle,
                     "backend": self.backend.name, "ok": True, "ttl": ttl,
                     "score": score, "source": source, "reason": reason,
                     "detail": res.detail})
        if self.on_block is not None and source != "p2p":
            try:
                self.on_block({"ip": spec.ip, "domain": spec.domain, "direction": spec.direction,
                               "ttl_seconds": ttl, "reason": reason, "source": source,
                               "handle": handle})
            except Exception:  # noqa: BLE001
                pass
        return BlockResult(ok=True, action="add", backend=self.backend.name, handle=handle,
                           detail=f"已封禁，TTL {ttl}s（{res.detail}）")

    def _find(self, needle: str) -> Optional[str]:
        """按 key / handle / ip 找活动记录。"""
        n = (needle or "").strip()
        if n in self._active:
            return n
        for k, rec in self._active.items():
            if rec.get("handle") == n or (rec.get("spec") or {}).get("ip") == n \
                    or (rec.get("spec") or {}).get("domain") == n:
                return k
        return None

    def unblock(self, needle: str, *, reason: str = "manual") -> BlockResult:
        """立即撤销（回滚）。按 key / handle / ip 都能匹配。"""
        key = self._find(needle)
        if not key:
            return BlockResult(ok=False, action="remove", backend=self.backend.name,
                               detail=f"未找到封禁记录: {needle!r}")
        rec = self._active[key]
        handle = str(rec.get("handle") or "")
        res = self.backend.remove(handle)
        if res.ok or res.dry_run:
            self._active.pop(key, None)
            self._save_state()
        self._audit({"ts": time.time(), "action": "remove", "key": key, "handle": handle,
                     "backend": self.backend.name, "ok": bool(res.ok), "reason": reason,
                     "detail": res.detail})
        return res

    # ------------------------------------------------------------------ #
    #  TTL 过期
    # ------------------------------------------------------------------ #
    def expire_due(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """把已到期的封禁逐条撤销。返回被撤销的记录列表。"""
        now = time.time() if now is None else now
        expired: List[Dict[str, Any]] = []
        for key in list(self._active):
            rec = self._active[key]
            if float(rec.get("expires_at", 0)) > now:
                continue
            handle = str(rec.get("handle") or "")
            res = self.backend.remove(handle)
            expired.append({"key": key, "handle": handle, "ok": bool(res.ok)})
            if res.ok or res.dry_run:
                self._active.pop(key, None)
            self._audit({"ts": now, "action": "expire", "key": key, "handle": handle,
                         "backend": self.backend.name, "ok": bool(res.ok),
                         "detail": res.detail})
        if expired:
            self._save_state()
        return expired

    # ------------------------------------------------------------------ #
    #  检测 → 封禁 快捷入口
    # ------------------------------------------------------------------ #
    def maybe_block_detection(self, det: Dict[str, Any]) -> Optional[BlockResult]:
        """从一条 Detection（ids/detectors.py 的 to_dict）自动决定是否封禁。

        分值规则：
          * 单条 ≥ ``min_score`` → 直接封（原行为）。
          * 单条不足，但**同一目标的多个不同规则**在 ``cumulate_window_seconds`` 内
            累加后 ≥ ``min_score`` → 也封（如 beacon_like 55 + uncommon_outbound_port 25 = 80）。
            同一规则重复命中**只计一次**（取最大值），否则高频噪声会把分刷上去。
        """
        ev = det.get("evidence") or {}
        ip = str(ev.get("dst_ip") or det.get("dst_ip") or "").strip()
        if not ip:
            return None
        score = int(det.get("score") or 0)
        rule = str(det.get("rule") or "")
        port = int(ev.get("dst_port") or 0)
        reason = f"{rule}: {str(det.get('detail', ''))[:120]}"

        eff = score
        if self.cumulate:
            total, rules = self._accumulate(ip, rule, score)
            if total > eff:
                eff = total
                reason = f"{reason}；同目标累积 {total} 分（{'、'.join(rules)}）"
        if eff < self.min_score:
            return None
        res = self.block(ip=ip, reason=reason,
                         score=eff, source="ids", ref=rule,
                         port=0 if port in (0, 443, 80) else port)
        if res.ok:
            self._accum.pop(ip, None)
        return res

    def _accumulate(self, ip: str, rule: str, score: int) -> Tuple[int, List[str]]:
        """把一条检出的分值累加到该目标的窗口里，返回 ``(累计分, 规则列表)``。"""
        now = time.time()
        rec = self._accum.get(ip)
        if rec is None or (now - float(rec.get("ts") or 0)) > self.cumulate_window:
            rec = {"ts": now, "rules": {}}
            self._accum[ip] = rec
        rec["ts"] = now                      # 滑动窗口：只要还在报就不过期
        rules: Dict[str, int] = rec["rules"]
        rules[rule or "?"] = max(int(rules.get(rule or "?") or 0), int(score))
        if len(self._accum) > 2000:          # 防内存滞胀
            cutoff = now - self.cumulate_window
            for k in [k for k, v in self._accum.items() if float(v.get("ts") or 0) < cutoff]:
                self._accum.pop(k, None)
        return sum(rules.values()), list(rules.keys())

    # ------------------------------------------------------------------ #
    def status(self) -> Dict[str, Any]:
        ok, why = self.backend.health()
        now = time.time()
        return {
            "backend": self.backend.describe(),
            "healthy": ok, "health_detail": why,
            "auto_block": self.auto_block, "min_score": self.min_score,
            "cumulate": self.cumulate, "cumulate_window": self.cumulate_window,
            "accumulating": len(self._accum),
            "default_ttl": self.default_ttl, "max_ttl": self.max_ttl,
            "active": len(self._active),
            "rules": [
                {"key": k, "handle": r.get("handle"),
                 "spec": r.get("spec"), "expires_in": max(0, int(r.get("expires_at", 0) - now)),
                 "score": r.get("score"), "source": r.get("source"),
                 "reason": str(r.get("reason") or "")[:120]}
                for k, r in self._active.items()
            ],
        }
