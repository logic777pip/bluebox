"""taskhub — bluebox 任务接受接口（供 oakridge 下发任务）。

模块边界
--------
* 只监听本机回环地址，或显式配置的白名单主机（`taskhub/config.yaml`）。
* 本机请求：`X-Agent-Token`（= keys/oakridge_task.key 的十六进制内容）。
* 非本机请求（白名单主机）：必须使用 AES-256-GCM + HMAC-SHA256 加密信封，
  带时间戳（±max_clock_skew_s）与 nonce 防重放；默认还禁止写类任务。
* 每个请求（放行或拒绝）都写审计 `logs/taskhub_audit.jsonl`。
* 任务执行复用 bluebox 既有模块（gui.core / sandbox.*），不绕过其安全边界。

本包只做「接受、鉴权、审核、执行、回报」，不新增任何绕过闸门的执行路径。
"""

__all__ = ["__version__"]
__version__ = "1.0.0"
