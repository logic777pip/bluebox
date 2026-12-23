#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""p2p/store.py — 记录集合（grow-only set）与各视图。

  * 合并 = 按 id 求并（幂等；重复收到同一条记录不改变任何东西）；
  * 视图：
      iocs()        → {"ips": set, "domains": set}   （给 ids.IocMemory 用）
      host_states() → {host_id: 最新一条 host_state}（按 ts 取最大 —— LWW）
      actions()     → 所有 action 记录（按 ts 升序）
  * 持久化：JSON 文件（`{"records": {id: rec}}`），重启后仍在。
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from p2p.records import KINDS, record_id

__all__ = ["GossipStore"]


class GossipStore:
    def __init__(self, path: Optional[str] = None, *, max_records: int = 20000) -> None:
        self.path = Path(path) if path else None
        self.max_records = int(max_records)
        self._records: Dict[str, Dict[str, Any]] = {}
        if self.path is not None:
            self.load()

    # ------------------------------------------------------------------ #
    def __len__(self) -> int:
        return len(self._records)

    @staticmethod
    def _normalize(rec: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(rec, dict):
            return None
        if rec.get("kind") not in KINDS:
            return None
        out = dict(rec)
        body = {k: v for k, v in out.items() if k != "id"}
        rid = record_id(body)
        # 现场算的 id 必须与自带的 id 一致（否则记录被篡改/构造错了）
        if out.get("id") and out["id"] != rid:
            return None
        out["id"] = rid
        return out

    def add(self, rec: Any) -> bool:
        """合并一条记录。返回是否「新增」。"""
        n = self._normalize(rec)
        if n is None:
            return False
        if n["id"] in self._records:
            return False
        if len(self._records) >= self.max_records:
            # 超过上限就丢最旧的（按 ts）
            oldest = sorted(self._records.values(), key=lambda r: r.get("ts", 0))[:1]
            for o in oldest:
                self._records.pop(o["id"], None)
        self._records[n["id"]] = n
        return True

    def add_many(self, recs: Iterable[Any]) -> int:
        n = 0
        for r in recs or []:
            if self.add(r):
                n += 1
        return n

    def all(self) -> List[Dict[str, Any]]:
        return list(self._records.values())

    def by_kind(self, kind: str) -> List[Dict[str, Any]]:
        return [r for r in self._records.values() if r.get("kind") == kind]

    # ------------------------------------------------------------------ #
    #  视图
    # ------------------------------------------------------------------ #
    def iocs(self) -> Dict[str, Set[str]]:
        ips: Set[str] = set()
        doms: Set[str] = set()
        for r in self._records.values():
            if r.get("kind") != "ioc":
                continue
            v = str(r.get("value") or "").strip().lower()
            if r.get("type") == "ip" and v:
                ips.add(v)
            elif r.get("type") == "domain" and v:
                doms.add(v)
        return {"ips": ips, "domains": doms}

    def host_states(self) -> Dict[str, Dict[str, Any]]:
        """每个 host_id 取 ts 最大的一条（LWW）。"""
        out: Dict[str, Dict[str, Any]] = {}
        for r in self._records.values():
            if r.get("kind") != "host_state":
                continue
            hid = str(r.get("host_id") or "")
            cur = out.get(hid)
            if cur is None or float(r.get("ts", 0)) >= float(cur.get("ts", 0)):
                out[hid] = r
        return out

    def actions(self) -> List[Dict[str, Any]]:
        return sorted((r for r in self._records.values() if r.get("kind") == "action"),
                      key=lambda r: float(r.get("ts", 0)))

    # ------------------------------------------------------------------ #
    def save(self) -> None:
        if self.path is None:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(
                json.dumps({"updated": time.time(), "records": self._records},
                           ensure_ascii=False),
                encoding="utf-8")
        except OSError:
            pass

    def load(self) -> None:
        if self.path is None:
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            recs = raw.get("records") if isinstance(raw, dict) else None
            if isinstance(recs, dict):
                for r in recs.values():
                    n = self._normalize(r)
                    if n is not None:
                        self._records[n["id"]] = n
        except Exception:  # noqa: BLE001
            pass

    def summary(self) -> Dict[str, int]:
        return {"total": len(self._records),
                "ioc": len(self.by_kind("ioc")),
                "host_state": len(self.by_kind("host_state")),
                "action": len(self.by_kind("action"))}
