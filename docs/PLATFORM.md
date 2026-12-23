# 平台化部署与外部集成（PLATFORM）

本文说明本次升级新增的四项能力：

1. **部署档案**：公司 / 学校 / 政务 / 分布式四种组织形态的配置与合规校验
2. **安全工具自动发现与复用**：把本机已安装的防火墙/EDR/取证工具绑定为 PDCERF 动作
3. **MCP**：作为客户端接入外部 MCP 服务器、作为服务端对外暴露只读工具
4. **自定义 Agent**：以 command / http 两种传输接入用户自建 Agent
5. **多主机协作（mesh）**：协调器 + 节点、分布式审批、断网续传、案例汇聚

> 设计原则与仓库一致：**默认拒绝、诚实失败、不假装执行、密钥只从环境变量读**。

---

## 0. 总览

```mermaid
flowchart LR
    subgraph 组织档案
      PROF[deployment/profiles/*.yaml<br/>company / school / government / distributed]
      PROV[deployment/provision.py<br/>render / validate / service]
      PROF --> PROV
    end

    subgraph 主机节点
      AG[agent/agent.py<br/>研判 + ActionGate + RAG]
      TR[agent/tool_runtime.py<br/>只读工具]
      EX[actions/executor.py<br/>R3 + PDCERF + R5]
      AD[actions/adapters/*<br/>sim / kape / sandbox / soar / discovered]
      INT[integration/<br/>discovery + bindings]
      MCPB[integration/mcp/bridge<br/>外部 MCP 工具]
      PA[integration/agents<br/>自定义 Agent]
      AG --> TR
      AG --> EX --> AD
      TR --> MCPB
      TR --> PA
      INT --> AD
    end

    subgraph 中心
      CO[mesh/coordinator.py<br/>节点/任务/事件/审批]
      ST[(MeshStore<br/>state.json + events.jsonl)]
      CO --- ST
    end

    NA[mesh/node.py 节点代理] --> CO
    EX --> NA
    PROV -.渲染配置.-> AG
    PROV -.渲染配置.-> NA
```

---

## 1. 部署档案（组织形态）

| 档案 | 适用 | 外部 MCP | 云情报 | 本地模型 | 审批人数 | 审计保留 | mesh |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `company` | 企业 SOC | 白名单 | 白名单 | 否 | 1 | ≥180 天 | 可选 |
| `school` | 学校/教育 | **禁止** | **禁止** | 是 | 1 | ≥90 天 | 可选 |
| `government` | 政务/等保2.0 | **禁止** | **禁止** | 是 | **2** | ≥180 天 | **必须** |
| `distributed` | 多站点 | 白名单 | 白名单 | 否 | 1 | ≥180 天 | **必须** |

```bash
python deployment/provision.py list
python deployment/provision.py show government

# 渲染一台主机的部署清单（自带合规校验，违规会以非 0 退出）
python deployment/provision.py render government --node web-01 --role node \
    --coordinator https://soc.intra:8780 --site 西区 --out configs/web-01/deployment.yaml

# 用档案约束校验当前仓库配置
python deployment/provision.py check government

# 生成服务模板（systemd / Windows 计划任务）
python deployment/provision.py service government --node web-01 --role node

# 自检（17 项，含 10 条负例）
python deployment/provision.py selftest
```

### 档案约束是怎么被强制的

不是文档约定，而是 `provision.validate_config()` 的**硬校验**（渲染时与 `check` 时都会跑）：

* `external_mcp: deny` → `mcp.enabled` 必须为 false
* `cloud_intel: deny` → `intel.providers` 只能含 `mock`
* `local_model_only` → `agent.backend ∈ {stub, llamacpp, ollama, local}`
* `approvals_required >= 2` → 必须 `mesh.enabled=true` 且 `mesh.approvals_required >= 2`
  （本地执行器只支持单审批人；双人审批由协调器承载）
* `allow_sim_fallback: false` → `actions.policy.allow_sim_fallback=false`
* `min_audit_retention_days` → `audit.retention_days` 必须显式声明且达标
* `require_protected_assets` → `protected_hosts` 等不能为空
* `strict_phase`（政务） → `actions.executor.strict_phase=true`

---

## 2. 安全工具自动发现与复用

### 流程

```
detect_tools()  ──► inventory(JSON)  ──► bindings_from_inventory()  ──► DiscoveredCommandsAdapter
  PATH/路径/进程         logs/security_tools_inventory.json      argv 模板 + 参数强校验       actions 的 discovered 适配器
```

```bash
python -m integration.cli discover            # 探测并写清单
python -m integration.cli discover --apply    # 预览对 actions/config.yaml 的改动
python -m integration.cli discover --apply --write   # 写入（带 .bak 备份）
python -m integration.cli bindings            # 查看生成了哪些命令绑定
```

本机（Windows）实测发现 `taskkill`、Windows 防火墙（netsh）、KAPE，可绑定 `kill_process` / `block_ip`。

### 目录（`integration/catalog.py`）

共 24 个工具指纹，**真正绑定命令行**的只有语义对得上的 7 条：

| 动作 | 工具 | 命令模板（argv 列表，无 shell） |
| --- | --- | --- |
| `block_ip` | Windows 防火墙 | `netsh advfirewall firewall add rule name=BT-Block-{src_ip} dir=out action=block remoteip={src_ip} enable=yes profile=any` |
| `block_ip` | iptables | `iptables -I OUTPUT -d {src_ip} -j DROP` |
| `block_ip` | nftables | `nft add rule inet filter output ip daddr {src_ip} drop` |
| `block_ip` | ufw | `ufw --force deny out to {src_ip}` |
| `kill_process` | taskkill | `taskkill /PID {pid} /F` |
| `kill_process` | kill | `kill -9 {pid}` |
| `capture_pcap` | tshark | `tshark -i any -a duration:{duration_seconds} -w {output}` |

其余工具（Defender、ClamAV、Suricata、osquery、Wazuh、Elastic、Splunk、Velociraptor、CrowdStrike、SentinelOne、YARA、auditd、tcpdump、Sysmon、Sandboxie、Redis…）
**只进清单、不自动绑动作** —— 它们的隔离/扫描/查询语义跟我们的动作契约对不上，
硬凑一条命令等于制造"看起来能执行"的假能力。

### 安全保证

* **参数强类型**：占位符只能取 `ip / int / port / id / enum / path`；`src_ip` 必须过
  `ipaddress` 校验（`203.0.113.9; rm -rf /` 这类直接被拒）。
* **不做 shell 拼接**：`subprocess.run(argv, shell=False)`。
* **目标主机校验**：`host_id` 必须是本机（或配置别名），否则拒绝——防止"在 A 上杀 B 的进程"。
* **方向校验**：封禁类绑定只接受 `outbound/both`；`inbound` 直接拒绝（回连应堵出向）。
* **管理员门**：需要提权的绑定在非管理员下直接失败。
* **诚实标注**：这些命令行绑定**不会**执行 TTL 过期，结果里明确写 `ttl_enforced=false`。

---

## 3. MCP（Model Context Protocol）

### 3.1 作为 MCP 服务端（对外暴露本系统能力）

```bash
python -m integration.mcp.server --stdio --no-propose      # 只读工具
python -m integration.mcp.server --stdio --kb --intel      # 追加知识库/情报工具
```

暴露的工具（**全部只读**）：

| 工具 | 说明 |
| --- | --- |
| `asset_lookup` | 资产台账查询 |
| `port_facts` | 端口标准性事实 |
| `list_security_tools` | 本机已发现的安全工具清单 |
| `kb_search` | 知识库检索（需 `--kb`） |
| `intel_lookup` | IOC 情报富化（需 `--intel`） |
| `propose_action` | 校验并登记候选动作，**不执行**（`executed=false`，写 `logs/mcp_proposals.jsonl`） |

资源：`blue-team://inventory/assets`、`blue-team://inventory/security-tools`。

> ⚠ 服务端**不存在**任何执行处置动作的工具。外部 Agent 最多只能"提案"，
> 真正执行必须回到本地 `ActionExecutor`（R3 + PDCERF + R5）。

### 3.2 作为 MCP 客户端（接入外部 MCP 服务器）

在 `agent/config.yaml`：

```yaml
mcp:
  enabled: true
  servers:
    - name: files
      transport: stdio
      command: [python, -m, my_mcp_server]
      allowed_tools: [search, read_summary]   # 空 = 不暴露任何工具
      timeout: 10
    - name: remote
      transport: http
      url: https://mcp.internal/rpc
      token_env: MCP_TOKEN                    # 令牌只从环境变量读
      allowed_tools: [lookup_ioc]
```

* 暴露工具名固定为 `mcp__<server>__<tool>`，不会与本地工具/动作重名。
* **默认拒绝**：`allowed_tools` 为空 → 一个工具也不暴露（"接入 ≠ 授权"）。
* 远端 `isError=true` 一律映射为 `ok=False`。
* 客户端只支持 `initialize / tools/list / tools/call / resources/list / resources/read`；
  服务端反向请求（sampling/roots）会收到 `-32601`。

---

## 4. 自定义 Agent

协议 `bt-agent/1`：

```
请求  {"protocol":"bt-agent/1","task":"...","alert":"...","case_id":"...","context":{...}}
应答  {"ok":true,"answer":"...","actions":[{"action":"query_logs","args":{...}}],"data":{}}
```

`agent/config.yaml`：

```yaml
peer_agents:
  enabled: true
  agents:
    - name: triage
      kind: command                 # command: stdin→stdout JSON；http: POST JSON
      command: [python, agents/triage.py]
      timeout: 20
      capabilities: [triage]
      allow_actions: []             # 空 = 不允许它提案任何动作
    - name: remote-analyst
      kind: http
      url: http://127.0.0.1:9000/ask
      token_env: ANALYST_TOKEN
      allow_actions: [query_logs]
```

* 外部 Agent 的 `actions` 是**提案**：必须同时在 `allow_actions` 白名单里
  且通过 `validate_action`（R3）才保留；**永不自动执行**。
* 超时强制终止子进程；非 JSON 输出如实报错。
* 接入 `ToolRuntime` 后模型可调用 `ask_<name>` 工具向它提问。

---

## 5. 多主机协作（mesh）

### 5.1 架构

```
   ┌──────────────────────── 协调器（中心） ─────────────────────────┐
   │ 节点注册 / 任务队列 / 事件日志 / 审批单 / 案例聚合                 │
   │ admin_key 只在协调器侧；节点只持有自己的 token                    │
   └──────────▲───────────────────────▲──────────────────────────────┘
              │ 心跳 / 拉任务 / 事件 / 审批查询（HMAC 签名）
   ┌──────────┴──────────┐   ┌──────────┴──────────┐
   │ 节点 web-01         │   │ 节点 db-01          │  ……
   │ 本地 ActionExecutor │   │ 本地 ActionExecutor │
   │ 本地安全工具绑定     │   │ 本地安全工具绑定     │
   │ spool（断网续传）    │   │ spool（断网续传）    │
   └─────────────────────┘   └─────────────────────┘
```

### 5.2 关键设计

* **认证**：`X-BT-Role/Id/Ts/Nonce/Sig`，HMAC-SHA256 覆盖 `METHOD\nPATH\nTS\nNONCE\nBODY`；
  时间窗 ±300s，nonce 去重 → 重放返回 409。
* **任务**：`action`（在节点本地执行 PDCERF 动作）、`discover`（发现工具）、`probe`（能力通告）。
  `node="*"` 广播到所有节点。
* **分布式审批**：节点执行不可逆动作时只会 `pending_confirmation`，并向协调器登记审批单；
  管理员（持有 admin_key）在协调器上 approve/reject；节点下次心跳拿到结论后
  用本地签名完成两阶段确认并执行。
  * 审批人数由协调器 `approvals_required` 决定（政务档案要求 2）；
  * **节点不能自批**（节点身份调用审批接口 → 403）。
* **案例汇聚**：节点上报事件（`action_result` / `approval_requested` / `approval_resolved`），
  协调器按 `id` 幂等去重，`GET /v1/admin/cases/<case_id>` 给出聚合视图。
* **断网续传**：协调器不可达时事件/结果写入 `spool.jsonl`，下次心跳成功后按序补发；
  事件有 id 去重，补发安全。4xx 不入 spool（配置/权限问题重放无意义）。
* **持久化**：`state.json`（节点/任务/审批，原子替换，600 权限）+ `events.jsonl`（只追加）。

### 5.3 快速开始

```powershell
# 1) 启动协调器（密钥只从环境变量读）
$env:BT_ADMIN_KEY = "<强随机串>"
python -m mesh.cli serve --host 0.0.0.0 --port 8780 --state-dir logs/mesh --approvals-required 2

# 2) 创建节点（一次性拿到 token）
python -m mesh.cli create-node --coordinator http://127.0.0.1:8780 --name web-01

# 3) 在每台主机上启动节点
python -m mesh.cli node --coordinator http://127.0.0.1:8780 --node-id n-xxxx --token <token>

# 4) 下发任务 / 审批 / 看案例
python -m mesh.cli dispatch --node n-xxxx --kind action --action query_logs ^
    --args-file actions/examples/args_query_logs.json --case-id INC-1
python -m mesh.cli approvals
python -m mesh.cli approve --proposal <pid> --decision approve --approver sec-lead
python -m mesh.cli case --case-id INC-1
```

### 5.4 信任边界（必须知道）

* 使用**对称密钥**（HMAC）：能防篡改与重放，但**不能**在协调器被攻陷后仍保证节点拒绝伪造审批
  （那需要非对称签名；本仓库不引入额外密码学依赖）。
* 默认明文 HTTP；跨网段请用 `--tls-cert/--tls-key` 或置于 TLS 反向代理之后。
* 单协调器（无选举/多主）；节点为无状态代理，重启后 pending 提案需重新申请。
* 节点 token 存在状态文件中（服务端验签需要），`state.json` 需 600 权限并妥善保管。

---

## 6. 命令速查

| 能力 | 命令 |
| --- | --- |
| 工具发现 | `python -m integration.cli discover [--apply --write]` |
| 命令绑定 | `python -m integration.cli bindings` |
| MCP 服务端 | `python -m integration.mcp.server --stdio` |
| 自定义 Agent 列表 | `python -m integration.cli agents` |
| 集成层自检 | `python -m integration.cli selftest`（34 项） |
| 协调器 | `python -m mesh.cli serve ...` |
| 节点 | `python -m mesh.cli node ...` |
| 管理 | `python -m mesh.cli create-node / nodes / dispatch / approvals / approve / case / tasks` |
| mesh 自检 | `python -m mesh.cli selftest`（16 项） |
| 部署档案 | `python deployment/provision.py list / render / check / service / selftest` |

---

## 7. 与既有模块的接线

* `actions/adapters/__init__.py`：新增 `discovered` 适配器工厂（位于 `kape` 之后、
  `containment_placeholder` / `sim` 之前——保持"越靠前越真实"的既有顺序约定）。
* `actions/config.yaml`：新增 `adapters.discovered`（默认 `enabled: false`）。
* `agent/tool_runtime.py`：`ToolRuntime(extra_defs=...)`，把 MCP 工具与自定义 Agent 合并进
  只读工具层；**同名本地工具优先，不被外部工具覆盖**。
* `agent/agent.py`：`mcp` / `peer_agents` 配置段（默认关闭）；初始化失败只降级不阻断。
* `agent/config.yaml`：新增 `mcp`、`peer_agents`、`audit.retention_days`。

---

## 8. 自检入口

| 自检 | 覆盖 | 命令 |
| --- | --- | --- |
| 集成层 34 项 | 目录自洽 / 发现 / 命令绑定安全 / MCP 往返 / Agent 白名单 / 工具注入 | `python -m integration.cli selftest` |
| mesh 16 项 | 签名重放 / 认证 / 任务 / 分布式审批 / 双人审批 / 越权 / 断网续传 / 持久化 | `python -m mesh.cli selftest` |
| 部署档案 17 项 | 四档案渲染 + 合规校验 + 10 条负例 + 服务模板 | `python deployment/provision.py selftest` |
