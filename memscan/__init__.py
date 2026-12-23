#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""memscan — 内存扫描：用户态进程内存特征扫描 + 外部取证工具全内存镜像 + 定时/随机调度。

  memscan.winmem     纯标准库（ctypes）用户态内存扫描（只读，需管理员才覆盖系统进程）
  memscan.external   探测并调用 WinPmem / Volatility / AVML（不存在则如实不可用）
  memscan.scheduler  定期 / 随机间隔调度（自定义间隔、抖动、随机区间）
  memscan.rules.yaml 防御侧内存特征规则（Mimikatz / 反射加载 / webshell 等）

自检：python -m memscan.cli selftest
"""

from __future__ import annotations

from .external import (  # noqa: F401
    build_volatility_command,
    build_winpmem_command,
    capture_full_memory,
    detect_memory_tools,
)
from .scheduler import MemoryScanScheduler, ScheduleConfig, next_delay  # noqa: F401
from .winmem import (  # noqa: F401
    load_rules,
    scan_process,
    scan_system,
    DEFAULT_RULES_PATH,
)

__all__ = [
    "load_rules", "scan_process", "scan_system", "DEFAULT_RULES_PATH",
    "detect_memory_tools", "capture_full_memory",
    "build_winpmem_command", "build_volatility_command",
    "ScheduleConfig", "MemoryScanScheduler", "next_delay",
]
