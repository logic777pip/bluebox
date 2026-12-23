#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ids/engine.py — 抓包 → 解析 → flow → 检测 的编排器。

用法（CLI 见 ids/cli.py）：
    eng = IdsEngine(cfg=load_config())
    eng.run(source, duration=60, on_detection=cb)          # 实时
    dets = eng.analyze_pcap("x.pcap")                      # 离线

IOC 来源（ids/intel.py 的 IocMemory）可以由 p2p 同步层喂进来 —— 这样「别的主机
已经在分析的 IOC」能立刻变成这边抓包层的判据。
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set

from ids.detectors import Detection, DetectorConfig, detect
from ids.flows import FlowTable
from ids.packets import ParsedPacket

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RULES_PATH = Path(__file__).resolve().parent / "rules.yaml"

__all__ = ["IdsEngine", "IocMemory", "load_config", "run_capture"]


def load_config(path: Optional[str] = None) -> Dict[str, Any]:
    """读 ids/rules.yaml（缺文件时用内置默认值）。"""
    p = Path(path) if path else DEFAULT_RULES_PATH
    try:
        import yaml  # noqa: PLC0415
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    return raw.get("detectors", raw) or {}


class IocMemory:
    """IOC 集合（ip / domain）：本地 feed + p2p 同步 都往这里加。"""

    def __init__(self) -> None:
        self.ips: Set[str] = set()
        self.domains: Set[str] = set()

    def add_ip(self, ip: str) -> None:
        ip = (ip or "").strip()
        if ip:
            self.ips.add(ip)

    def add_domain(self, d: str) -> None:
        d = (d or "").strip().lower().strip(".")
        if d:
            self.domains.add(d)

    def is_malicious_ip(self, ip: str) -> bool:
        return ip in self.ips

    def is_malicious_domain(self, dom: str) -> bool:
        d = (dom or "").strip().lower().strip(".")
        if d in self.domains:
            return True
        return any(d.endswith("." + x) for x in self.domains)

    def load_json(self, path: str) -> int:
        """从 {"ips": [...], "domains": [...]} 载入；返回新增条数。"""
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return 0
        n = 0
        for ip in (data.get("ips") or []):
            before = len(self.ips)
            self.add_ip(str(ip))
            n += len(self.ips) - before
        for dm in (data.get("domains") or []):
            before = len(self.domains)
            self.add_domain(str(dm))
            n += len(self.domains) - before
        return n

    def summary(self) -> Dict[str, int]:
        return {"ips": len(self.ips), "domains": len(self.domains)}


@dataclass
class _Stats:
    packets: int = 0
    detections: int = 0
    evaluations: int = 0
    last_eval_ts: float = 0.0


class IdsEngine:
    """把报文喂进来 → 出 Detection。"""

    def __init__(self, *, cfg: Optional[Dict[str, Any]] = None,
                 intel: Optional[IocMemory] = None,
                 cooldown: float = 300.0, idle_timeout: float = 300.0) -> None:
        self.dc = DetectorConfig.from_dict(cfg)
        self.table = FlowTable(idle_timeout=idle_timeout)
        self.intel = intel
        self.cooldown = float(cooldown)
        self.stats = _Stats()
        self._seen: Dict[tuple, float] = {}

    # ------------------------------------------------------------------ #
    def feed(self, pkt: ParsedPacket) -> None:
        self.stats.packets += 1
        self.table.add(pkt)

    def _dedupe(self, dets: Iterable[Detection], now: float) -> List[Detection]:
        fresh: List[Detection] = []
        for d in dets:
            key = (d.rule, json.dumps(d.evidence, sort_keys=True, ensure_ascii=False))
            last = self._seen.get(key)
            if last is not None and now - last < self.cooldown:
                continue
            self._seen[key] = now
            fresh.append(d)
        return fresh

    def evaluate(self, now: Optional[float] = None) -> List[Detection]:
        now = time.time() if now is None else now
        flows = self.table.snapshot()
        dets = detect(flows, cfg=self.dc, intel=self.intel, now=now)
        fresh = self._dedupe(dets, now)
        self.stats.evaluations += 1
        self.stats.last_eval_ts = now
        self.stats.detections += len(fresh)
        self.table.prune(now)
        return fresh

    # ------------------------------------------------------------------ #
    def run(self, source: Any, *, duration: Optional[float] = None,
            eval_interval: float = 5.0, stop_event: Any = None,
            on_detection: Optional[Callable[[Detection], None]] = None) -> List[Detection]:
        """从 source（PacketSource）读包并周期评估；返回全部新 Detection。"""
        all_dets: List[Detection] = []
        t0 = time.time()
        last_eval = 0.0
        for pkt in source.iter_packets():
            self.feed(pkt)
            now = time.time()
            if now - last_eval >= eval_interval:
                last_eval = now
                for d in self.evaluate(now):
                    all_dets.append(d)
                    if on_detection:
                        on_detection(d)
            if duration is not None and now - t0 >= duration:
                break
            if stop_event is not None and stop_event.is_set():
                break
        for d in self.evaluate(time.time()):
            all_dets.append(d)
            if on_detection:
                on_detection(d)
        return all_dets

    def analyze_pcap(self, path: str) -> List[Detection]:
        """离线分析一个 pcap：把所有包喂进来，然后评估一次。"""
        from ids.packets import parse_pcap  # noqa: PLC0415
        for pkt in parse_pcap(path):
            self.feed(pkt)
        return self.evaluate(time.time())


def run_capture(kind: str = "auto", *, seconds: float = 60.0,
                out_path: Optional[str] = None, intel_file: Optional[str] = None,
                cfg: Optional[Dict[str, Any]] = None,
                eval_interval: float = 5.0,
                auto_block: bool = False) -> Dict[str, Any]:
    """便捷入口：起一个源跑 N 秒，把命中的 Detection 写 jsonl。返回摘要。

    ``auto_block=True`` 时把每条高置信检出交给 ``firewall.BlockManager``
    （门槛/TTL/保护名单/审计都在那一层，这里不重复判策略）。
    """
    from ids.capture import make_source  # noqa: PLC0415
    eng = IdsEngine(cfg=cfg or load_config())
    if intel_file:
        eng.intel = IocMemory()
        eng.intel.load_json(intel_file)
    src = make_source(kind)
    out_fh = None
    if out_path:
        p = Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        out_fh = p.open("a", encoding="utf-8")

    mgr = None
    blocked: List[Dict[str, Any]] = []
    if auto_block:
        try:
            from firewall.manager import BlockManager, load_config as _fw_cfg  # noqa: PLC0415
            mgr = BlockManager(_fw_cfg())
        except Exception:  # noqa: BLE001
            mgr = None

    def _on_det(d: Detection) -> None:
        if out_fh is not None:
            out_fh.write(json.dumps(d.to_dict(), ensure_ascii=False) + "\n")
            out_fh.flush()
        if mgr is None:
            return
        try:
            res = mgr.maybe_block_detection(d.to_dict())
        except Exception as exc:  # noqa: BLE001
            blocked.append({"rule": d.rule, "ok": False, "detail": str(exc)})
            return
        if res is not None:
            blocked.append({"rule": d.rule, "ok": bool(res.ok), "detail": res.detail})

    found: List[Detection] = []
    try:
        with src:
            found = eng.run(src, duration=seconds, eval_interval=eval_interval,
                            on_detection=_on_det if (out_fh or mgr) else None)
            if out_fh:
                out_fh.flush()
    finally:
        if out_fh is not None:
            out_fh.close()
    return {"source": src.name, "packets": eng.stats.packets,
            "detections": [d.to_dict() for d in found],
            "count": len(found),
            "flows": len(eng.table),
            "blocked": blocked,
            "blocker": mgr.backend.name if mgr is not None else None}
