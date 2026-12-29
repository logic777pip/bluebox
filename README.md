# blue-team-agent

**蓝队应急响应 Agent + 主机防御层**：单卡 8GB 显存上微调的蓝队专用模型（Qwen2.5-3B + QLoRA），
外面套一层**通用入侵检测 → 可插拔防火墙封禁 → 去中心化多主机联动 → 社工投递面防御**，
所有动作都要过安全闸门，每一步可审计、可回滚。

> 完整开发过程 / 实验记录 / 失败与修正 → [`docs/DEVELOPMENT_REPORT.md`](docs/DEVELOPMENT_REPORT.md)

## 优势（都有自检与实测背书）

| 优势 | 具体是什么 |
| --- | --- |
| **不针对特定 C2 设防** | 报文级 IDS 用 11 条**行为/统计**规则（信标周期性、端口扫描、DGA、DNS 隧道、外传体积、TLS 无 SNI、横向多主机、IOC…）+ 内存结构启发式（私有页里的 PE 映像 / .NET `BSJB`），换一个 C2 不用改检测代码 |
| **防火墙是接口，不是硬编码** | `FirewallBackend` + `@register` 注册表：`netsh` / `iptables` / `nftables` / `ufw` / `http_api`（对接硬件/云防火墙）/ `plan`（只出计划）。换设备只改 `firewall/config.yaml` 一行 |
| **封禁有策略、能回滚** | `BlockManager`：高置信门槛（`score ≥ 60`，**同目标多规则累积**也算）、TTL 到期自动撤销、保护名单、活跃规则上限、幂等续期、状态落盘 + 全量审计、`unblock` 立即回滚 |
| **多主机联动是去中心化的** | `p2p/` 无中心协调器：节点间双向 HMAC 签名 + nonce 防重放，反熵 gossip 同步**情报（IOC）/ 入侵状态 / 动作执行**；收到对端 `action` 就在本机封禁（带 `source=p2p` 防回环） |
| **社工投递面覆盖全** | `.lnk` 命令行解析、双扩展名 / RLO 伪装、Office 宏、压缩包夹带、ISO/镜像、钓鱼 URL（品牌冒用 / typosquat / punycode / userinfo / IP 主机 / IOC）、U 盘 autorun 与隐藏文件——全部**只读**分析 |
| **动作必须有闸门** | 7 道放行检查（G1–G5 准入闸门 + 两阶段确认 + 不可逆动作暂停），`soceng`/`sandbox`/`forensics` 等模块用 AST 证明「本模块无执行能力」 |
| **抗幻觉** | RAG 接地校验 + `claim_verifier`（编造判据检测）+ 机制级审计 H1–H4，64 条 A/B 实测 |
| **诚实** | 不吹「查杀」：明确写了看不出来什么、误报在哪、为什么不能替代杀毒软件（见下方安全边界） |

## 架构

```mermaid
flowchart TB
    subgraph 检测层
      IDS[ids<br/>报文/流行为检测] --- NS[net_sensor<br/>连接级传感器] --- MS[memscan<br/>内存启发式] --- SOC[soceng<br/>社工投递面]
    end
    检测层 --> AGENT[agent<br/>Qwen2.5-3B QLoRA + RAG + 情报 + 接地校验]
    AGENT --> GATE[security 闸门<br/>schema / G1-G5 / 两阶段确认]
    GATE --> ACT[actions 执行器<br/>7 道放行检查 + 适配器]
    ACT --> FW[firewall 接口<br/>netsh/iptables/nftables/ufw/http_api]
    ACT --> TOOLS[soar / kape / sandbox / filesystem]
    FW -.on_block.-> P2P[p2p 无源化多主机<br/>IOC + 入侵状态 + 动作]
    P2P -.-> 检测层
```

## 快速开始

```powershell
# 一键启动（Windows）：双击或命令行
.\start.bat              # 交互菜单（自检 / IDS+封禁 / 监控 / P2P / Agent / GUI / 防火墙 / 社工 / 模型服务 / 后台常驻）
.\start.bat 1            # 非交互：环境自检 + 全量模块自检
.\start.bat 2            # 非交互：IDS 实时抓包 + 自动封禁
.\start.bat b            # 后台常驻：IDS + 监控 + P2P + TTL清理 + GUI（无窗口，自动开浏览器）
.\start.bat d            # ★ 一键部署：依赖检查 → 工具发现/接入 → 后台启全部模块 → 开控制台
.\start.bat l            # （可选）轻量档：仅监控+GUI，常驻 ≈92MB
.\start.bat s            # 状态：CPU% / 内存MB（含子进程）/ 进程数 / GUI 地址
.\start.bat x            # 停止全部后台组件
.\start.bat a            # 登录自启（i=登记 / s=查询 / r=移除）

# 或手动：
# Windows（PowerShell）。Linux/macOS 见下方「Linux 版」
python -m venv .venv; .\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 一键自检（全部模块 + 联动冒烟）
python tools\run_selftests.py         # 跑全量自检并汇总（可选）
python tools\selftest_summary.py      # 汇总 logs/*_selftest.json
python tools\smoke_host_defense.py    # 检测→封禁→P2P→对端封禁  10/10
```

### Linux 版（Debian / Ubuntu x86_64）

`start.sh` 已升级为与 `start.bat` 对等的完整菜单（1–9 / M / D / B / L / S / X / A），
并兼容旧版 llama.cpp 参数（`./start.sh --action status` 等）：

```bash
./start.sh                 # 交互菜单
./start.sh 1               # 环境自检 + 全量模块自检
./start.sh d               # 一键部署：依赖 → 工具发现 → 后台启动全模块 → GUI
./start.sh b | l | s | x   # 后台常驻（普通 / 轻量）/ 状态 / 停止
./start.sh a i|s|r         # 登录自启（systemd --user，失败退回 XDG autostart）
./start.sh 9               # 本地模型服务（llama.cpp，自动选 cuda/cpu）
```

便携发布包：`blue-team-agent-linux-amd64-v1.3.0.tar.gz`（源码 + 脚本 + Linux 版 llama.cpp
二进制，不含 GGUF）由 `python tools/make_release.py` 生成，解压后 `chmod +x start.sh && ./start.sh`。

Linux 功能边界（诚实降级）：托盘图标为 Win32 专属 → 仅浏览器访问；系统通知走 `notify-send`；
进程创建事件源在 Linux 改为 `/proc` 轮询（约 0.5s）；防火墙封禁/最小影响封锁走
`iptables` / `nftables` / `ufw`（需 root）；KAPE、Sandboxie、netsh 等 Windows 工具明确报告不可用。

主机防御层常用命令：

```powershell
python -m ids.cli sniff --seconds 60 --out logs\ids_hits.jsonl      # 实时抓包检测
python -m ids.cli analyze capture.pcap --json                       # 离线分析
python -m firewall.cli backends; python -m firewall.cli status      # 后端可用性 / 当前封禁
python -m firewall.cli block 203.0.113.77 --ttl 600 --score 80 --reason "ids ioc_match"
python -m firewall.cli unblock 203.0.113.77                         # 立刻回滚
python -m p2p.cli node --id host-a --port 8200 --peers peers.json --state logs\p2p_a.json
python -m soceng.cli attach "发票.pdf.lnk" --json                    # 附件 / URL / U盘同套 CLI
```

Agent / 训练 / 部署 / 靶场 / 树莓派 IDS 等命令，全部在 [开发报告](docs/DEVELOPMENT_REPORT.md) 与 `docs/` 里。

## 换模型：llama.cpp 授权目录 + 自动发现

`agent/models.yaml` 指定**授权模型目录**（默认 `deployment/llamacpp/models`，`extra_dirs` 可加 `D:/models`）；
往目录里放 `.gguf` 就会被自动发现，无需登记：

```powershell
python -m agent.models dir                 # 授权目录（在不在、有几个 gguf）
python -m agent.models list                # 自动发现到的模型（★ = 当前 active）
python -m agent.models use <name> --apply  # 切换 active，并重启 llama-server 加载它
python -m agent.models doctor              # 校验：目录 / GGUF / llama-server /props 是否一致
```

- `start.bat` 菜单 **[M]** = 同一入口；`start.ps1 -Action up` 与 `deploy_llamacpp.py serve`
  在没显式给 `--model` 时会自动用注册表 active 的 GGUF。
- 安全边界：只从授权目录（`models_dir` / `extra_dirs` / 环境变量 `BT_MODELS_DIR`）发现模型，
  目录外的文件不会被自动当成模型；本模块只 `stat` 文件不解析内容。
- 需要给某个模型单独设 `ctx`/`ngl`/`port` 时：`python -m agent.models add <name> --gguf <path> --ctx 8192`（同名覆盖自动发现）。

## 模块地图

| 目录 | 干什么 | 自检 |
| --- | --- | --- |
| `ids/` | 报文级通用 IDS：抓包、解析、流表、11 条行为规则、IOC 匹配 | 23 |
| `firewall/` | 防火墙接口层：6 个后端 + `BlockManager` 策略（门槛/累积/TTL/回滚/审计） | 32 |
| `p2p/` | 无源化多主机联动：HMAC 签名、反熵 gossip、动作执行 | 14 |
| `soceng/` | 社工防御：`.lnk` / 附件 / URL / U盘 | 17 |
| `memscan/` | 进程内存扫描 + **结构级**启发式（PE / .NET） | 24 |
| `actions/` | PDCERF 动作层：schema、执行器、适配器（含 `firewall`） | 38 |
| `security/` | 安全基线：脱敏、动作闸门 G1–G5、编造判据、机制级审计 | 多个 |
| `agent/` `rag/` `intel/` | 主 Agent、抗幻觉检索、威胁情报富化；**模型注册表 `agent/models.py`（授权目录自动发现＋切换）** | 16 |
| `integration/` `mesh/` | 安全工具发现/绑定、MCP、多主机协作（中心协调器版） | 34 / 16 |
| `forensics/` `sandbox/` | KAPE 取证联动、沙箱只读固化与交接 | — |
| `raspi-ids/` | 树莓派旁路 IDS 装置（Suricata + Redis Stream） | — |
| `training/` `adversarial/` `cyber_range/` | QLoRA 训练、对抗鲁棒性、红蓝自博弈靶场 | — |
| `incident/` `notify/` `lowlevel/` `gui/` | 事件流程、Windows 通知、底层探测、只读 GUI | 34 / 19 / 15 |
| `taskhub/` | **oakridge 任务接受接口**：本机+白名单主机，AES-256-GCM 信封，审计落盘（`python -m taskhub.cli serve`） | 31 |
| `tools/` | 自检汇总、一键自检、**后台常驻 `daemon.py`**、端到端冒烟、资源探针、评测拆解 | — |
| `start.bat` | Windows 一键启动（菜单 + 参数：`1`自检 `2`IDS封禁 `3`监控 `4`P2P `5`Agent `6`GUI `7`防火墙 `8`社工 `9`模型 `t`任务接口 `b`后台常驻 `s`状态 `x`停止 `a`自启） | — |

## 文档

- [`docs/HOST_DEFENSE.md`](docs/HOST_DEFENSE.md) — **本轮重点**：IDS / 防火墙接口 / 无源化 P2P / 社工防御 的设计与用法、阈值表、安全边界
- [`docs/DEVELOPMENT_REPORT.md`](docs/DEVELOPMENT_REPORT.md) — 完整开发报告（含全部实验与踩坑）
- [`docs/ENTERPRISE.md`](docs/ENTERPRISE.md) · [`docs/PLATFORM.md`](docs/PLATFORM.md) · [`docs/VBOX_TESTING.md`](docs/VBOX_TESTING.md)
- [`docs/C2_RESPONSE_TEST.md`](docs/C2_RESPONSE_TEST.md) — 用真实 C2（AsyncRAT / orca 内存加载）打自己，验证检测与响应
- [`docs/ATTACK_MATRIX_REPORT.md`](docs/ATTACK_MATRIX_REPORT.md) · [`docs/ATTACK_MATRIX_ROUND2.md`](docs/ATTACK_MATRIX_ROUND2.md) — 攻防识别评测与消融
- [`docs/FALSE_POSITIVE_REDUCTION.md`](docs/FALSE_POSITIVE_REDUCTION.md) · [`docs/SANDBOX_ANALYSIS.md`](docs/SANDBOX_ANALYSIS.md) · [`docs/FORENSICS_KAPE.md`](docs/FORENSICS_KAPE.md)
- [`docs/RASPI_IDS.md`](docs/RASPI_IDS.md) · [`docs/GUI.md`](docs/GUI.md) · [`docs/REMOTE_ACCESS_HARDENING.md`](docs/REMOTE_ACCESS_HARDENING.md)
- [`docs/TASK_API.md`](docs/TASK_API.md) — **oakridge 任务接受接口（taskhub）**：端点、任务类型、本机/白名单主机、AES-256-GCM 信封与审计

## 验证状态

- 自检：`tools/selftest_summary.py` 汇总 11 个模块 **266 项全过**（ids 23 / memscan 24 / firewall 32 / p2p 14 / soceng 17 / actions 38 / incident 34 / integration 34 / lowlevel 15 / mesh 16 / notify 19）；额外：`tools/daemon.py selftest` 10/10、`tools/net_sensor.py --selftest` 32/32、`tools/proc_watch.py` 4/4
- 端到端联动：`tools/smoke_host_defense.py` **10 / 10**
- 虚拟机：VirtualBox 上 Win10 22H2 / Win11 真机测试（部署、自检、真实探测全过，见 `docs/VBOX_TESTING.md`）
- 真 C2 实测：AsyncRAT（.NET 内存加载）与 orca 均被 `net_sensor` + `memscan` 检出并给出响应（`docs/C2_RESPONSE_TEST.md`）

## 安全边界（不夸大）

- 行为检测对「伪装成正常 HTTPS 的低速 C2」有限，必须与 `net_sensor` / `memscan` / IOC 情报叠加。
- 默认 `plan` 后端只出计划不动系统；真改防火墙需要管理员/root，`health()` 不满足会直接拒绝。
- P2P 用对称密钥 HMAC（防篡改、防重放，但密钥泄漏等于身份被冒用），节点间走明文 HTTP，跨网段请套隧道。
- `soceng` 只做静态判据：不脱壳、不反混淆、不模拟执行；Office 宏只判「有没有 VBA」，不判「宏干了什么」。
- 本系统**不能替代杀毒软件**：它是研判与响应加速器，不是查杀引擎。
