# -*- coding: utf-8 -*-
"""ids — 通用网络入侵检测（packet 级抓包 + flow 级聚合 + 行为/统计检测器）。

模块划分：
  packets  —— 纯 Python 报文解析（IPv4/IPv6/TCP/UDP/DNS/TLS-SNI/HTTP）
  capture  —— 抓包源后端（pcap 文件 / Windows raw socket / Linux AF_PACKET / tshark）
  flows    —— flow 聚合与特征
  detectors—— **通用**检测器（基于行为/统计/结构，不针对某个 C2 家族的字符串）
  engine   —— 源 → 解析 → 聚合 → 检测 的编排
  cli      —— `python -m ids.cli ...`

设计原则（与项目其余部分一致）：
  * 零第三方依赖（只 stdlib）。
  * 解析失败返回 None，绝不抛异常打断采集线程。
  * 检测器只产出「证据 + 分值 + 严重度」，是否告警/封禁由上层策略决定。
"""

__all__ = ["packets", "capture", "flows", "detectors", "engine"]
