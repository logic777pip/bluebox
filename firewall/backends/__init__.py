# -*- coding: utf-8 -*-
"""firewall/backends — 各防火墙后端（import 即自注册到 firewall.base 的注册表）。

加新后端的步骤（模块化接入）：
  1. 在本目录新建 xxx.py，写一个 `FirewallBackend` 子类，加 `@register("xxx")`；
  2. 在下面的 import 里加一行；
  3. `firewall/config.yaml` 的 `backend: xxx` 选中（或 `firewall.cli backends` 查看）。
不改 firewall/base.py、不改 manager、不改 actions 适配器。
"""

from . import plan      # noqa: F401
from . import netsh     # noqa: F401
from . import iptables  # noqa: F401
from . import nftables  # noqa: F401
from . import ufw       # noqa: F401
from . import http_api  # noqa: F401

__all__ = ["plan", "netsh", "iptables", "nftables", "ufw", "http_api"]
