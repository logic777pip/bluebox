#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""memscan/scheduler.py — 内存扫描调度：自定义间隔 / 随机间隔。

用户要求「支持自定间隔定期/随机进行内存扫描」，两种模式：
  mode=interval : 固定基准间隔 ± 抖动（jitter），保证可预测又不被攻击者卡点
  mode=random   : 每隔 [random_min, random_max] 秒均匀随机取下一次触发时间

另支持 `external_every`：每 N 次扫描做一次全内存镜像抓取（抓取较慢、需管理员）。
调度器与实际扫描解耦：传入 run_once_fn 即可（便于测试/复用）。
"""

from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional

__all__ = ["ScheduleConfig", "next_delay", "MemoryScanScheduler"]


@dataclass
class ScheduleConfig:
    enabled: bool = False
    mode: str = "random"                 # interval | random
    interval_seconds: int = 3600
    jitter_seconds: int = 600
    random_min_seconds: int = 900
    random_max_seconds: int = 7200
    external_every: int = 0              # 每 N 次做一次外部全内存抓取；0=不做

    @classmethod
    def from_dict(cls, raw: Optional[Dict[str, Any]]) -> "ScheduleConfig":
        raw = raw or {}
        return cls(
            enabled=bool(raw.get("enabled", False)),
            mode=str(raw.get("mode") or "random").lower(),
            interval_seconds=max(1, int(raw.get("interval_seconds") or 3600)),
            jitter_seconds=max(0, int(raw.get("jitter_seconds") or 0)),
            random_min_seconds=max(1, int(raw.get("random_min_seconds") or 900)),
            random_max_seconds=max(1, int(raw.get("random_max_seconds") or 7200)),
            external_every=max(0, int(raw.get("external_every") or 0)),
        )

    def normalized(self) -> "ScheduleConfig":
        c = ScheduleConfig(**self.__dict__)
        if c.random_max_seconds < c.random_min_seconds:
            c.random_max_seconds = c.random_min_seconds
        return c


def next_delay(cfg: ScheduleConfig, rng: Optional[random.Random] = None) -> float:
    """返回下次扫描的等待秒数（确定性可注入 rng）。"""
    c = cfg.normalized()
    r = rng or random
    if c.mode == "random":
        return float(r.uniform(c.random_min_seconds, c.random_max_seconds))
    base = float(c.interval_seconds)
    jitter = float(c.jitter_seconds)
    if jitter <= 0:
        return base
    return float(max(1.0, base + r.uniform(-jitter, jitter)))


class MemoryScanScheduler:
    """周期/随机内存扫描调度器。run_once_fn(do_external: bool) -> Any。"""

    def __init__(self, cfg: ScheduleConfig, run_once_fn: Callable[[bool], Any], *,
                 rng: Optional[random.Random] = None,
                 sleep_fn: Callable[[float], None] = time.sleep,
                 clock_fn: Callable[[], float] = time.time) -> None:
        self.cfg = cfg
        self.run_once_fn = run_once_fn
        self.rng = rng or random.Random()
        self._sleep = sleep_fn
        self._clock = clock_fn
        self._stop = threading.Event()
        self._runs = 0
        self.last_run_at: Optional[float] = None

    @property
    def runs(self) -> int:
        return self._runs

    def next_delay(self) -> float:
        return next_delay(self.cfg, self.rng)

    def stop(self) -> None:
        self._stop.set()

    def tick(self, *, do_external: Optional[bool] = None) -> Any:
        """执行一次扫描；是否附带外部抓取可由 do_external 指定，否则按 external_every 判断。"""
        self._runs += 1
        if do_external is None:
            n = self.cfg.external_every
            do_external = bool(n > 0 and self._runs % n == 0)
        self.last_run_at = self._clock()
        return self.run_once_fn(bool(do_external))

    def run_forever(self, max_iterations: Optional[int] = None) -> None:
        """阻塞运行，直到 stop() 或达到 max_iterations（测试用）。"""
        count = 0
        while not self._stop.is_set():
            delay = self.next_delay()
            deadline = self._clock() + delay
            while not self._stop.is_set() and self._clock() < deadline:
                remaining = max(0.0, deadline - self._clock())
                self._sleep(min(remaining, 1.0))
            if self._stop.is_set():
                break
            try:
                self.tick()
            except Exception:  # noqa: BLE001
                pass
            count += 1
            if max_iterations is not None and count >= max_iterations:
                break
