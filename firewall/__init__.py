# -*- coding: utf-8 -*-
"""firewall — 接口式、模块化的防火墙联动层。

  base.py      抽象接口 FirewallBackend + BlockSpec/BlockResult + 注册表
  backends/    各厂商/系统实现（netsh / iptables / nftables / ufw / http_api / plan）
  manager.py   BlockManager：高置信自动封禁 + TTL 自动过期 + 回滚 + 审计 + 持久化
  cli.py       python -m firewall.cli backends|block|unblock|list|expire|selftest

接入动作层：actions/adapters/firewall.py（`actions/config.yaml: adapters.order` 里加 `firewall`）。
"""

from . import base  # noqa: F401
from . import backends  # noqa: F401  (触发注册)

__all__ = ["base", "backends", "manager"]
