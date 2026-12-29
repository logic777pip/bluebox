# 任务接受接口（taskhub）— 供 oakridge 下发任务

oakridge 是编排层，只做情报分析和任务编排；真正执行在三个 agent 里。
本接口就是 bluebox 这一端的「任务投递口」：oakridge 把任务发到这里，
bluebox 鉴权、审核、执行并把结果回报。

代码：`taskhub/`（只依赖标准库 + bluebox 既有模块，自检 31 项）。

## 快速开始

```powershell
# 1) 生成配置与预共享密钥（已有 keys/oakridge_task.key 时保留）
python -m taskhub.cli init

# 2) 把令牌填进 oakridge：设置 → Agents 端点 → bluebox → token
python -m taskhub.cli token

# 3) 启动接口（也可用 start.bat [T]）
python -m taskhub.cli serve

# 4) 自检
python -m taskhub.cli selftest
```

配置：`taskhub/config.yaml`（`bind_host` 默认 `127.0.0.1`，`port` 默认 `8730`）。

## 安全模型

| 来源 | 判定 | 要求 |
|---|---|---|
| 回环（127.0.0.0/8、::1） | 本机 | `X-Agent-Token: <keys/oakridge_task.key 的内容>` |
| `allowed_hosts` 里的 IP / CIDR | 白名单主机 | **必须**发加密信封（`X-Agent-Envelope: 1`），明文 token 直接 403 |
| 其他任何来源 | 拒绝 | 403 `peer_not_allowed` |

非本机（白名单主机）信封：

```json
{
  "v": 1, "kid": "oakridge-task", "ts": 1760000000,
  "nonce": "base64(12字节)", "alg": "AES-256-GCM+HMAC-SHA256",
  "ct": "base64(密文)", "tag": "base64(GCM tag)",
  "mac": "hex(HMAC-SHA256)"
}
```

- 密钥派生：`master = hexdecode(token)`（不足 32 字节则 `sha256(token)`）；
  `enc = HMAC-SHA256(master,"bluebox-task-enc")`；`mac = HMAC-SHA256(master,"bluebox-task-mac")`。
- `mac` 覆盖信封除 `mac` 外的全部字段（键排序、紧凑 JSON）。
- 校验顺序：字段 → MAC → 时间戳（±`max_clock_skew_s`，默认 120s）→ nonce 防重放 → AES-256-GCM 解密。
- **写类任务**（会改变主机状态）非本机来源默认拒绝（`allow_remote_write: false`），
  只有显式放开才允许。
- 每个请求（放行或拒绝）都写审计：`logs/taskhub_audit.jsonl`；任务记录写 `logs/taskhub_tasks.jsonl`。

## 端点（`/api/agent/v1`）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/health` | 公开最小响应（无敏感信息） |
| GET | `/manifest` | 任务类型清单 + 是否允许远端写 |
| POST | `/tasks` | 接受并执行一条任务（同 `task_id` 幂等） |
| GET | `/tasks` | 最近 100 条任务 |
| GET | `/tasks/<task_id>` | 任务状态 / 结果 |
| POST | `/tasks/<task_id>/cancel` | 标记取消（同步任务无法中断正在执行的调用） |

`POST /tasks` 请求体：

```json
{
  "task_id": "blue-0001", "kind": "status", "params": {},
  "title": "…", "objective": "…", "targets": ["…"],
  "scope_ref": "engagement-2026-Q3-001", "issued_by": "oakridge",
  "created_at": "2026-12-29T16:00:00+08:00"
}
```

响应（同步执行）：`{"ok":true,"task_id":"…","status":"done|blocked|failed","result":{…}}`。

## 任务类型

| kind | 写 | 对应 bluebox 能力 |
|---|---|---|
| `status` | 否 | `gui.core.status()` 状态摘要 |
| `search` | 否 | `gui.core.search_all(query, kinds, path, limit)` 日志/报告检索 |
| `read_report` | 否 | `gui.core.read_report(path)` |
| `extract_payload` | 否 | `sandbox.sandboxie.extract_to_vault(path)`：样本只读提取进 vault + 三哈希（**不执行**） |
| `prepare_dynamic_analysis` | 否 | `sandbox.dynamic_handoff.build_handoff(...)`：生成人工动态分析交接物（**不执行**） |
| `contain_block` | **是** | `gui.core.containment_add(indicator, ttl_seconds, reason, apply_now)` |
| `contain_unblock` | **是** | `gui.core.containment_remove(names)` |
| `whitelist_add` / `whitelist_remove` | **是** | `gui.core.whitelist_*` |
| `kape` | **是** | `gui.core.kape_run(execute, sim, module, target)`（默认只出计划） |

`allowed_kinds: null` = 全部可用；填子集可再收窄。参数校验在 `taskhub/handlers.py`，
未知类型 → 400，非法参数 → 400，bluebox 闸门拒绝 → `status=blocked`。

## oakridge 侧对应

- 设置 → Agents 端点 → bluebox：`base_url=http://127.0.0.1:8730`，`token=<key>`；
  非本机目标（白名单主机）自动走加密信封，无需其他开关。
- 编排页新增蓝队任务时 `action` 填上表里的 kind，`params` 填对应参数对象。
