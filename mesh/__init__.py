#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mesh — 多主机协作层（协调器 / 节点 / 分布式审批 / 断网续传）。

    mesh.protocol     HMAC 签名、nonce 重放防护、事件 id
    mesh.transport    HTTP 服务端/客户端（只对 GET 重试）
    mesh.store        节点 / 任务 / 事件 / 审批 状态（可持久化）
    mesh.coordinator  协调器 API（注册、下发、事件汇聚、审批、案例视图）
    mesh.node         节点代理（心跳、领任务、本地执行、spool 断网续传）

自检：python -m mesh.selftest
"""

from __future__ import annotations

from .coordinator import Coordinator  # noqa: F401
from .node import NodeAgent, NodeConfig  # noqa: F401
from .protocol import (  # noqa: F401
    MESH_PROTOCOL_VERSION,
    MeshAuthError,
    MeshProtocolError,
    MeshReplayError,
    NonceCache,
)
from .store import MeshStore  # noqa: F401
from .transport import (  # noqa: F401
    MeshApiError,
    MeshClient,
    MeshHTTPServer,
    MeshTransportError,
)

__all__ = [
    "MESH_PROTOCOL_VERSION", "MeshStore", "Coordinator",
    "NodeConfig", "NodeAgent",
    "MeshHTTPServer", "MeshClient", "MeshTransportError", "MeshApiError",
    "NonceCache", "MeshAuthError", "MeshReplayError", "MeshProtocolError",
]
