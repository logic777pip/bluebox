# 企业级增强与 Windows 10 / 11 适配说明

本文件描述「企业标准强化」阶段的架构、配置与运维要点，以及 Windows 10 / 11 适配层。

## 1. 总体架构：本地模型过滤/初判 + 线上 API 总控

```
告警/遥测
  │
  ├─ ① RAG 检索（本地知识库）──────────────────────────────┐
  ├─ ② 情报富化（security/policy.yaml 白名单过滤情报源）    │
  ├─ ③④ 本地小模型推理（Qwen2.5-3B LoRA / llama.cpp）      │
  ├─ ⑤ 接地校验 / 动作白名单 / 准入闸门 / PDCERF 动作执行   │
  ├─ ⑤b 本地判定（security/attack_judge.judge）            │
  │      └─ 仅当 attack / unclear / suspicious / 需复核 /     │
  │         接地失败 / 结论模糊矛盾 → 升级「线上 API 总控」     │
  │         （agent/llm_router.py，OpenAI 兼容）              │
  ├─ ⑥ 严重度计算（agent.agent.compute_severity）           │
  ├─ ⑦ 邮件告警（notify/，企业 SMTP relay，多收件人，去重）   │
  └─ ⑧ 事件响应（incident/：证据库 + 样本保全 + VSS 备份）   │
```

* **线上总控**（`agent/llm_router.py`）：
  * `OnlineRouter.should_escalate()` 决定是否升级（本地结论 attack/unclear/suspicious、接地失败、需复核、hedged/contradictory）。
  * 带**限速**（`max_per_minute` / `max_per_day`）、**熔断**（连续失败 `failure_threshold` 次 → 冷却 `cooldown_seconds`）、
    **预算**与**审计**（`logs/online_api_audit.jsonl`）。
  * 出网前统一脱敏（`security.sanitize.mask_text`）：凭据/Token/邮箱始终脱敏；IP 是否脱敏由
    `online_api.redaction.mask_ip` 决定（默认 false，因为动作参数需要真实 IP）。
  * 线上不可用（无 key / 网络失败 / 熔断）→ **回退本地结论**，不阻断主流程；`AgentResponse.online_error` 记录原因。
* **误报率控制**：
  * 本地 3B 模型只做过滤/初判；不确定或判攻击时交线上大模型复核并纠正（假阳性/假阴性）。
  * 准入闸门（G1–G5）与 PDCERF 阶段前置/两阶段确认仍然生效，线上模型的建议动作同样要过闸门与执行层。
  * 内存/低层检测采用「首次运行只建基线」策略，避免把已有设备/进程全报一遍。

## 2. 白名单策略（`security/policy.yaml` + `security/enterprise_policy.py`）

| 区块 | 约束 |
| --- | --- |
| `mcp` | `enforce: true`；只有 `allowed_servers` 里的服务器可启动，且工具必须在 `allowed_tools[server]` 白名单内 |
| `intel` | `allowed_providers` / `allowed_hosts`：情报源白名单；`filter_intel_providers()` 在 Agent 初始化时过滤 |
| `online_api` | `require_https: true` + `allowed_hosts`（默认 `api.deepseek.com`、`dashscope.aliyuncs.com`、`api.openai.com`） |
| `adapters` | `allowed`：动作适配器白名单（sim/soar/kape/discovered/containment_placeholder/...） |

验证：`python security/enterprise_policy.py --selftest`、`--show`。

## 3. 邮件告警（`notify/`）

* `notify/config.yaml`：`smtp_host/port/user/use_tls/use_ssl`、`recipients`（多个）、`dry_run`。
  * 账号密码从环境变量读（`SMTP_USERNAME`/`SMTP_PASSWORD` 或配置里指定的变量名），**不落盘**。
  * 触发口径：`triggers.verdicts`（默认 attack + unclear）+ `min_severity`（attack ≥ MEDIUM，unclear ≥ HIGH）+ `attack_strict_always`。
  * 去重：`dedupe_seconds`（同 case+verdict+指纹窗口内只发一次），状态落 `logs/alerts_state.json`。
  * 审计：`logs/alerts_audit.jsonl`（脱敏）。
* 默认 `dry_run: true`（不真发信）；填入企业 SMTP relay 并改 `dry_run: false` 后生效。
* 校验 `python -m notify.cli check`；自检 `python -m notify.cli selftest`。

## 4. 系统-1 层检测（`lowlevel/`：BadUSB / DMA / 固件引导）

| 模块 | 检测信号 | 级别 |
| --- | --- | --- |
| `lowlevel.usb` | 新 HID/键盘设备；同一设备从存储切换为键盘（形态切换）；新 USB 设备 | HIGH / HIGH / LOW |
| `lowlevel.dma` | 新 Thunderbolt/USB4 设备；新 PCI 设备（DMA 保护关闭时升级为 HIGH）；内核 DMA 保护关闭 | HIGH / MEDIUM-HIGH / MEDIUM |
| `lowlevel.firmware` | Secure Boot 关闭；启动项含 TESTSIGNING/NOINTEGRITYCHECKS 等；引导关键文件哈希变化 | HIGH / MEDIUM / HIGH |

* 首次运行**只建基线**（`logs/lowlevel/baseline.json`），只报姿势类问题；之后按差异报警。
* 用法：`python -m lowlevel.cli scan --json --out logs/lowlevel_scan.json`；重置基线 `reset-baseline`；自检 `selftest`。
* 白名单 `allowed_usb` / `allowed_pci`（设备 ID 或 `VID_xxxx&PID_xxxx` 子串）。

## 5. 内存扫描（`memscan/`）

* `memscan/winmem.py`：ctypes（`VirtualQueryEx` + `ReadProcessMemory`）扫描用户态进程内存，
  规则来自 `memscan/rules.yaml`（Mimikatz/Meterpreter/Cobalt Strike/AMSI 绕过/WebShell 等），
  同时匹配 ASCII 与 UTF-16LE；只记录 **规则 + 地址**，不落盘内存原文。
  * **默认只扫私有提交内存**（`scan.include_images: false`）：DLL 镜像/映射区里到处是合法字符串
    （dbghelp.dll 导出 `MiniDumpWriteDump`、amsi.dll 导出 `AmsiInitialize`…），在 Win11 24H2 实测中
    曾在几乎每个进程命中、并把单次扫描拖到 ~480 s；默认只扫私有内存后噪声与耗时都大幅下降。
  * `scan.detect_rwx` 默认 `false`（V8/Chromium 类应用的合法 JIT 会产生 RWX 私有区）。
  * 管理员下自动尝试启用 `SeDebugPrivilege`（`debug_privilege` 字段可确认）；PPL 进程不可读会跳过而非报错。
* `memscan/external.py`：探测 WinPmem / Volatility / AVML；构造命令；`dry_run` 默认 true；真实抓取需管理员。
* `memscan/scheduler.py`：`mode: interval`（固定 ± jitter）或 `mode: random`（区间随机）；`external_every` 每 N 次附带抓取全内存镜像。
* 用法：`python -m memscan.cli scan` / `tools` / `capture [--real]` / `schedule [--once]` / `selftest`。

## 6. 事件响应（`incident/`：证据 / 备份 / 恢复 / 样本）

* `incident.evidence.EvidenceVault`：按 `case_id` 存证（text/json/file/sample），每条记录 SHA-256 + 大小 + 时间，
  `manifest.json` 可校验（`verify()` 检出缺失/篡改）；样本进 `samples/<sha16>_<原名>` 并设只读；
  文件名净化防路径穿越；存证内容统一脱敏。
* `incident.backup.BackupManager`：三种可插拔策略
  * `vss`（默认）：Windows 卷影复制（`Win32_ShadowCopy.Create`，PowerShell `-EncodedCommand`）+ `robocopy` 从卷影拷出关键目录；
    默认 `dry_run: true`；结束后删除卷影（`keep_shadow: false`）。
  * `copy`：纯 Python 复制（跨平台）。
  * `command`：自定义 argv 模板（`{src}` `{dst}` `{case_id}`）。
  * 恢复两阶段：`restore_plan()` 生成 `restore_<case>.ps1`（或 `.sh`）；`restore(confirm=True)` 才真正写回。
* `incident.responder.IncidentResponder`：告警 → 证据（含系统快照）→ 样本 → 备份 → 告警邮件 → 摘要与 manifest。
* 默认备份目标：hosts 目录、计划任务（`System32\Tasks`）、用户/公共启动项、桌面、文档。
* 用法：`python -m incident.cli selftest|snapshot|backup --case X [--real]|restore-plan --case X|restore --case X [--confirm]|respond ...`。

## 7. Windows 10 / 11 适配（`security/win_compat.py`）

| 项目 | Windows 10 | Windows 11 |
| --- | --- | --- |
| 版本判定 | `build < 22000` | `build >= 22000`（注册表 `ProductName` 不可信，一律按 build） |
| 最低支持 | **1809 (17763)** | 全部（21H2 / 22H2 / 23H2 / 24H2 / 25H2 / 未来 build 不误判） |
| WMIC | 有（已弃用） | **24H2 (26100+) 默认移除** → 本系统全程不使用 wmic，走 PowerShell CIM / 原生命令 |
| Secure Boot 姿势 | 可能是 Legacy BIOS → 注册表键缺失 → 报 `unknown`（不误报 disabled） | 强制 UEFI + Secure Boot（键必存在） |
| 内核 DMA 保护键 | 1803+ 才有 → 旧版本报 `unknown` | 有 |
| HVCI | 2004+ 可读 | 支持 |
| LSASS 等进程 | 可读（取决于权限） | 默认 PPL → OpenProcess 失败 → **跳过**而不是报错 |
| PowerShell | 5.1（`System32\WindowsPowerShell\v1.0`） | 同左；统一 `-EncodedCommand`（UTF-16LE base64）避免引号/编码问题 |
| 卷影复制 | `vssadmin` + `System32\Tasks` 等路径 | 同左；恢复脚本同样以 PowerShell/robocopy 实现 |
| VSS 备份 | Win32_ShadowCopy（CIM） | 同左 |

* `security/win_compat.py`：`os_info()` / `capabilities()` / `compat_notes()` / `tool_path()` / `run_powershell()`；
  `python -m security.win_compat --info`、`--selftest`。
* **Windows 控制台编码**：中文环境下 `python` 直接打印中文到管道/GBK 控制台会 `UnicodeEncodeError`；
  各 CLI 已调用 `enable_utf8_stdio()`，批量脚本请设置 `PYTHONIOENCODING=utf-8` / `PYTHONUTF8=1`。
* **32 位 Python 跑在 64 位 Windows**：跨进程内存扫描受限，`capabilities().memscan_userland` 会提示改用 64 位 Python。

## 8. 配置接线（已正式启用）

* `agent/config.yaml`：`actions.enable_executor: true`、`actions.dry_run: false`（不可逆动作仍保留两阶段确认，`auto_confirm: false`）；
  新增 `online_api`、`alerts`、`incident`、`lowlevel`、`memscan` 段落。
* `actions/config.yaml`：`executor.dry_run: false`、`policy.allow_sim_fallback: false`（没有真实适配器就返回 unavailable，绝不假装成功）、
  `adapters.discovered.enabled: true`。
* `notify/config.yaml`：SMTP 占位符 + `dry_run: true`（部署时填企业 relay 并改 false）。
* `incident/config.yaml`：`backup.strategy: vss`、`dry_run: true`（确认后改 false）。
* `memscan/config.yaml`：`schedule.enabled: false`（常驻时打开；`mode: random`）。
* `lowlevel/config.yaml`：`report_posture: true`；设备白名单按现场填写。

## 9. 自检清单

| 模块 | 命令 |
| --- | --- |
| Windows 10/11 适配 | `python security/win_compat.py --selftest` |
| 企业白名单 | `python security/enterprise_policy.py --selftest` |
| 线上 API 路由 | `python -m agent.llm_router --selftest` |
| 邮件告警 | `python -m notify.cli selftest` |
| 系统-1 层检测 | `python -m lowlevel.cli selftest` |
| 内存扫描 | `python -m memscan.cli selftest` |
| 事件响应 | `python -m incident.cli selftest` |
| 端到端接线 | `python tools/smoke_wiring.py` |
| 既有模块 | `python -m actions.selftest` / `python -m integration.selftest` / `python -m mesh.selftest` / `python deployment/provision.py selftest` |
