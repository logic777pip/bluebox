# -*- coding: utf-8 -*-
"""p2p — 「无源化」多主机联动：**去中心化对等 gossiping**（无中心协调器）。

与 mesh/ 的区别：
  * mesh/  有 coordinator（中心）：node 注册到它、任务/审批都经过它；
  * p2p/   没有中心：每个节点既是服务端也是客户端，彼此直接交换记录；
           任何节点都可以离线，其余节点照常工作（anti-entropy，最终一致）。

同步的三类状态（用户要求）：
  1. **情报**     kind=`ioc`   —— ip / domain + 置信度 + 来源
  2. **入侵状态** kind=`host_state` —— host_id → compromised / suspected / clean（LWW）
  3. **动作执行** kind=`action` —— block_ip / block_domain / ...（其它节点可据此**也执行**）

模块：records（记录/签名）、store（grow-only 集合 + 视图）、node（HTTP 同步 + gossip 循环）、cli。
"""
