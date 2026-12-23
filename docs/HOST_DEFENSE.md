# 主机防御层：通用 IDS → 防火墙联动 → 无源化多主机 → 社工防御

> 设计目标：**不为任何一种特定 C2 / 攻击手法设防**。检测靠行为与统计特征（报文、流、内存结构），
> 处置靠可插拔的防火墙接口，多主机靠去中心化 P2P 同步（无中心协调器）。
> 所有模块纯标准库、可独立自检、默认不产生副作用（dry-run / plan）。

## 总览

```mermaid
flowchart LR
    subgraph 数据源
      P[packet 抓包<br/>raw socket / tshark / pcap]
      C[连接级 net_sensor]
      M[进程内存 memscan]
      S[投递面<br/>邮件附件 / URL / U盘]
    end
    P --> IDS[ids 引擎<br/>流表 + 11 条行为规则]
    M --> HEUR[memscan.heuristics<br/>内存 PE / .NET 结构]
    S --> SOC[soceng<br/>lnk / 附件 / URL / usb]
    IDS --> D{检出 Detection<br/>rule + score + evidence}
    HEUR --> D
    SOC --> D
    D -->|score ≥ 60| BM[firewall.BlockManager<br/>策略层：门槛/TTL/回滚/审计]
    BM --> BK[FirewallBackend]
    BK --> N[netsh]
    BK --> I[iptables / nftables / ufw]
    BK --> H[http_api → 硬件/云防火墙]
    BK --> PL[plan 仅出计划]
    BM -.on_block.-> P2P[p2p 节点<br/>反熵 gossip]
    P2P -.action 记录.-> BM2[对端 BlockManager]
    P2P -.ioc 记录.-> IDS2[对端 ids 引擎 intel]
    P2P -.host_state.-> SOC2[对端入侵状态面板]
```

## 1. 报文级 IDS（`ids/`）

**数据源**（`ids/capture.py`）：`PcapFileSource` / `RawSocketSource`（Windows `SOCK_RAW + SIO_RCVALL`，Linux `AF_PACKET`）/ `TSharkSource` / `NullSource`；`--kind auto` 自动挑可用的。
**解析**（`ids/packets.py`）：纯标准库解 Ethernet / Linux SLL / Raw IP → IPv4/IPv6 → TCP/UDP/ICMP，含 DNS QNAME、TLS SNI、HTTP method/URI/Host/UA。
**流表**（`ids/flows.py`）：双向归并（按 (ip,port) 排序规范 key），记录连接次数/时长/上下行字节/DNS 名/SNI/UA/最大载荷。

**11 条规则**（`ids/detectors.py`，阈值在 `ids/rules.yaml`，全部可调）：

| 规则 | 看什么 | 分数 |
| --- | --- | --- |
| `uncommon_outbound_port` | 目的端口不在常见/软端口集合 | 25 |
| `beacon_like` | 同目标多次连接、间隔方差小 | 55 |
| `port_scan` | 单源扫多端口 | 50 |
| `dga_like_dns` | 长 QNAME + 高熵 + 少元音 | 35 |
| `dns_tunnel_dns` | 超长 QNAME / 单域海量子域 | 35 |
| `exfil_volume` | 上行字节远大于下行 | 40 |
| `http_suspicious_client` | 可疑 UA / 裸 UA / 非浏览器行为 | 30 |
| `tls_hello_no_sni` | TLS 握手无 SNI | 15 |
| `icmp_large_payload` | ICMP 大载荷 | 30 |
| `lateral_multi_host` | 单源打多个内网主机 | 45 |
| `ioc_match` | 命中 IOC（IP / 域名后缀） | 80 |

口径：`score ≥ 30` 值得研判，`≥ 60` 视为高置信（自动封禁门槛）。

```bash
python -m ids.cli backends                      # 有哪些抓包后端可用（含是否管理员）
python -m ids.cli analyze samples.pcap --json   # 离线分析
python -m ids.cli sniff --seconds 60 --out logs/ids_hits.jsonl
python -m ids.cli sniff --seconds 60 --block    # 高置信检出直接交给 firewall.BlockManager 封禁
python -m ids.cli selftest                      # 23 项
```

## 2. 内存启发式（`memscan/heuristics.py`）

在既有「特征串命中」之外，增加**结构级**判据（不依赖具体家族）：

- `mem_private_pe_image`（HIGH）：内存缓冲区里出现 `MZ` + 合法 `e_lfanew` + `PE\0\0`（私有提交页里的 PE 映像）。
- `mem_dotnet_metadata`（MEDIUM）：出现 `BSJB`（.NET metadata 签名）→ 内存加载的 .NET 程序集（C2/加载器常见）。

`memscan/config.yaml` 的 `scan.heuristics: true` 可开关；输出字段与原有 finding 完全一致。

## 3. 防火墙接口层（`firewall/`）

**接口**：`FirewallBackend`（ABC）实现 `health / add / remove / capabilities / list_rules`，用 `@register(name)` 注册；
`firewall/config.yaml: backend: auto` 会按平台挑（Windows → `netsh`，POSIX → `iptables`）。

| backend | 平台 | 封 IP | 封域名 | 说明 |
| --- | --- | --- | --- | --- |
| `netsh` | Windows | ✅ | — | `advfirewall firewall add rule dir=out/in action=block remoteip=... profile=any` |
| `iptables` | Linux | ✅ | — | `OUTPUT -d <ip> -j DROP`（`-m comment --comment BT-Block`） |
| `nftables` | Linux | ✅ | — | 自建 `table inet bt_block` + output/input 链 |
| `ufw` | Linux | ✅ | — | `ufw deny out to <ip>` |
| `http_api` | 任意 | ✅ | ✅ | `POST /block`、`POST /unblock`、`GET /health`，Bearer key 取自环境变量 |
| `plan` | 任意 | — | — | 只出计划，绝不改防火墙（默认安全档） |

**策略层** `firewall.BlockManager`（所有封禁都必须过这里）：

- `auto_block` + `min_score`：分值不够不下规则；`force=True` 或 `--force` 人工越权。
- **同目标累积打分**（`cumulate: true`，窗口 `cumulate_window_seconds: 900`）：单条不足门槛时，
  同一目标的**多个不同规则**在窗口内叠加到门槛也封（如 `beacon_like` 55 + `uncommon_outbound_port` 25 = 80）；
  **同一规则重复命中只计一次**（取最大值）—— 否则高频噪声会把分刷上去。封禁成功后清空该目标的累积。
- `protected_ips`：回环/关键主机永不封；`validate_spec` 拒绝回环、未指定地址、组播、非法端口、非法域名。
- **TTL + 自动回滚**：默认 3600s，上限 `max_ttl_seconds`；`expire_due()` 到期自动 `remove`。
- 幂等续期（同 key 不重复下规则）、`max_active_rules` 上限、状态落盘 `logs/firewall_state.json`、全量审计 `logs/firewall_audit.jsonl`。
- `on_block` 回调：可把封禁广播给 P2P（`source=='p2p'` 时不回调，防回环）。

```bash
python -m firewall.cli backends                 # 每个后端 health() + 能力
python -m firewall.cli status
python -m firewall.cli block 203.0.113.77 --ttl 600 --score 80 --reason "ids ioc_match"
python -m firewall.cli unblock 203.0.113.77     # 立即回滚（按 ip/handle/key 都行）
python -m firewall.cli expire                   # 到期撤销
python -m firewall.cli selftest                 # 32 项
```

动作层已接入：`actions/adapters/firewall.py`（`block_ip` / `block_domain`），走 `actions` 的 7 道放行检查，
`ToolResult.rollback` 会带上 `python -m firewall.cli unblock <handle>`。

## 4. 无源化多主机联动（`p2p/`）

**没有中心协调器**：每个节点自己起 HTTP 服务、各自保存全量状态，两两之间用共享密钥 HMAC 签名。

- 记录类型（`p2p/records.py`）：`ioc`（ip/domain，带置信度）、`host_state`（`compromised/suspected/clean`）、`action`（`block_ip/block_domain` + TTL）。
- 记录 id = 内容规范化后 sha256 前 24 位 → **只增不改**（grow-only set），天然幂等，可任意重传。
- `host_state` 用 LWW（按 `ts` 取新）。
- 协议：`POST /v1/p2p/sync`、`GET /v1/p2p/health`；头 `X-P2P-Node / X-P2P-Ts / X-P2P-Nonce / X-P2P-Sig`；
  签名 = HMAC-SHA256(`method|path|ts|nonce|` + body)；时钟偏移 >120s 拒绝；nonce 300s 内重放拒绝。
- 反熵 gossip：每轮把自己全量状态发给对端，互相对齐（`gossip_once()` / `run_forever()`）。
- 收到对端 `action` → `attach_firewall(manager)` 注册的回调在本地执行封禁（`source="p2p"`）。
- `as_intel()` 把 IOC 直接喂给 `ids` 引擎（鸭子类型 `is_malicious_ip/is_malicious_domain`）。

```bash
python -m p2p.cli node --id host-a --port 8200 --peers peers.json --state logs/p2p_a.json
python -m p2p.cli selftest                      # 14 项（3 节点，含 401/重放/篡改 id）
```

`peers.json` 形如 `[{"node_id": "host-b", "url": "http://10.0.0.2:8200", "secret": "<共享密钥>"}]`。

## 5. 社工攻击防御（`soceng/`）

覆盖 APT 常见投递面（**只读分析，绝不执行样本**）：

| 模块 | 判据（规则名/分数） |
| --- | --- |
| `lnk.py` | 解析 `.lnk` 的 StringData（相对路径/工作目录/参数）：`lnk_exec_chain`(45) `lnk_hidden_window`(30) `lnk_encoded_command`(35) `lnk_suspect_target`(25) `lnk_script_target`(30) `lnk_long_args`(20) |
| `attachments.py` | `att_rlo_spoof`(80) `att_double_extension`(60) `att_archive_dangerous`(55) `att_macro_office`(60/55) `att_dangerous_ext`(45) `att_container_image`(40) `att_archive_encrypted`(30)；`.lnk` 附件自动叠加 lnk 判据 |
| `urls.py` | `url_ioc_hit`(80) `url_brand_impersonation`(65) `url_userinfo`(60) `url_typosquat`(55) `url_punycode`(50) `url_ip_host`(35) `url_suspicious_tld`(25) `url_nonstandard_port`(25) `url_many_subdomains`(20) |
| `usb.py` | `usb_autorun`(60/30) `usb_root_lnk` `usb_dangerous_files` `usb_double_extension`(45) `usb_root_executable`(35) `usb_hidden_files`(25) + 逐个 `.lnk` 深查 |

统一输出：`score`、`severity`、`verdict ∈ {clean, suspicious, malicious}`（`≥30` suspicious，`≥60` malicious）。

```bash
python -m soceng.cli attach "C:\Users\x\Downloads\发票.pdf.lnk" --json
python -m soceng.cli lnk    C:\Users\x\Downloads\setup.lnk
python -m soceng.cli url    "http://microsoft.com.evil-login.top/login"
python -m soceng.cli usb    E:\
python -m soceng.cli selftest                   # 17 项
```

## 6. 联动实测（不碰系统防火墙）

`python tools/smoke_host_defense.py` —— 两主机 + 两个进程内 P2P 节点，用 `FakeBackend` 代替真防火墙，**10/10**：

1. host-a 发现 IOC → gossip 到 host-b
2. host-b 的 ids 引擎（intel 来自 p2p）命中 `ioc_match`（80）
3. host-b `BlockManager` 自动封禁（带 TTL），`on_block` 生成 action 记录
4. gossip → host-a 收到 action → 本机也封禁（来源标记 `p2p`）
5. `host_state: host-b=compromised` 同步
6. TTL 到期 → 两端都自动撤销

## 7. 自检 / 回归

```bash
python tools/selftest_summary.py     # 汇总 logs/*_selftest.json
```

### 7.1 后台常驻 + GUI 控制台（`tools/daemon.py` / `start.bat`）

`start.bat` 菜单：`D` = 一键部署+启动全部、`B` = 后台常驻、`S` = 状态、`X` = 停止、`A` = 登录自启。

```powershell
.\start.bat d                       # 一键：部署检查 → 工具发现/接入 → 后台启全部 → 开控制台
.\start.bat l                       # （可选）轻量档：只监控 + 控制台
.\start.bat s                       # 状态：CPU% / 内存MB(含子进程) / 进程数 / GUI 地址
.\start.bat x                       # 停止全部
python tools\deploy.py --discover --wire --start --profile full --open
python tools\daemon.py start --profile light     # light / normal(默认) / full
```

**性能控制（实测）**：

| 档位 | 组件 | 常驻内存合计（含子进程） |
| --- | --- | --- |
| `light` | monitor（关 PowerShell 事件源、30s 轮询）+ gui | **≈ 92 MB** |
| `normal` | ids + monitor(15s) + p2p + fw_expire + gui | **≈ 255 MB** |
| `full` | 再加 memscan（需 `memscan/config.yaml: schedule.enabled=true`，默认关） | 正常同上 |

- 进程优先级统一降到 `BELOW_NORMAL`（不抢前台）；`--llm` **默认合**（会再起 llama-server ≈2GB 显存）。
- 每个组件日志 `logs/run/<name>.out` 超过 4MB 自动滚动成 `.1`（防磁盘泄漏）。
- `status` 内存数 = **进程树合计**（venv 转发器 + 真解释器 + conhost 都算）；超 400MB 预算会在状态里告警。
- `ids` 在无抓包源（非管理员且无 tshark）时会立即退出，`status` 会把日志末行“没有可用抓包源”当原因列出来。
- 托盘图标常驻：`gui` 组件带 `gui/tray.py`（纯 ctypes），左键开控制台、右键退出；无需管理员。

设计要点：

- 每个组件一个独立后台进程：`CREATE_NO_WINDOW`（无黑框）+ stdin=NUL + 输出→`logs/run/<name>.out`，
  pid 落盘 `logs/run/<name>.pid`（json：pid/started/argv/out）。
- **探活不用 `os.kill(pid,0)`**（Windows 上那是直接杀进程）→ `OpenProcess` + `GetExitCodeProcess==259`。
- 停止用 `taskkill /F /T /PID`（`net_sensor` 会起 PowerShell 事件源 / llama-server 子进程，要连树收）。
- 组件：`ids`（`ids.cli sniff --seconds 0 --block`，0=无限）、`monitor`（`net_sensor --loop --notify`，`--llm` 可选）、
  `p2p`（`p2p.cli node --id <主机名> --port 8200`）、`gui`（`gui/server.py --read-only`，带托盘）。
- GUI 的带令牌 URL 由 `gui/server.py` 写进 `logs/gui_runtime.json`，`daemon.py status` 直接读它并校验 pid 存活。
- 组件**意外退出**时 `status` 会把 `.out` 最后一行打出来当原因（例：`ids` 无抓包源/非管理员）。

| 模块 | 通过 |
| --- | --- |
| ids | 23 / 23 |
| memscan | 24 / 24 |
| firewall | 32 / 32 |
| p2p | 14 / 14 |
| soceng | 17 / 17 |
| actions（含 firewall 适配器） | 38 / 38 |
| daemon（后台常驻） | 10 / 10 |
| 其余既有模块（incident / integration / lowlevel / mesh / notify / win_compat …） | 全过 |

## 8. 安全边界（写清楚，不夸大）

- IDS 是**行为/统计**检测：对「长得像正常 HTTPS 的低速 C2」检出率有限，必须与 `net_sensor` / `memscan` / IOC 情报叠加。
- 自动封禁只在 `score ≥ min_score` + 不在保护名单 + 未达 `max_active_rules` 时生效；默认 `plan` 后端只出计划。
- `netsh/iptables/nftables/ufw` 需要管理员/root；`health()` 不满足时会拒绝执行并说明原因。
- P2P 用**对称密钥**（HMAC）而非公钥体系：能防篡改与重放，但密钥泄漏等于节点身份被冒用；
  节点之间走明文 HTTP，跨网段请套隧道或走内网。
- `soceng` 只做静态判据，不脱壳、不反混淆、不模拟执行；Office 宏只判「有没有 VBA」，不判「宏干了什么」。
