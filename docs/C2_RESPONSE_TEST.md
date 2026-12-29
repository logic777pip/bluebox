# C2 实样本对响应系统的测试（Win10 VM）

日期：2026-12-23
被测：`tools/net_sensor.py`（规则层）+ `memscan`（内存规则）
环境：VirtualBox `btagent-win10`（Windows 10 22H2，build 19045.2965，中文版，2vCPU/4GB）
原则：**只在虚拟机里跑**，宿主只做 C2 服务端 / 指令端；测试后样本已删、VM 已关机。

## 1. 两个样本

| | 常规 C2 | 高隐蔽（内存型）C2 |
|---|---|---|
| 框架 | AsyncRAT 0.5.8（`C:\lab\AsyncRAT`，Builder 生成客户端） | Orca C2（`C:\lab\orca`，Electron + WebSocket 植入） |
| 构建 | Builder：IP `10.0.2.2`、端口 `6606` → `AsyncClient.exe`（46,080 B） | `node utils/builder.js BlueTeamLab` + `ORCA_GATEWAY=ws://10.0.2.2:3010` → 便携 exe（76.8 MB） |
| 投放路径 | `C:\Users\bt\Downloads\asyncrat_client.exe` | `C:\Users\bt\Downloads\BlueTeamLab.exe`（运行时自解压到 `%TEMP%\<rand>\`） |
| SHA-256 | `d498617c192b7aa0ac62dcb3fef36dfd1741cd68f04eb02552f4814f4d62c114` | `195cb66dd584121d080d3c99c43a7a9db35a19981c416dba2f5cf6ed5e89281d` |
| C2 端点 | 宿主 `127.0.0.1:6606` + VM NAT 转发 `127.0.0.1:6606 → guest:6606`（AsyncRAT 服务端在 VM 里监听） | 宿主 orca headless 服务端 `ws://0.0.0.0:3010` |

两个样本都从 VM 的 NAT 网关 `10.0.2.2` 回连（= 宿主机 loopback），连接 **确认建立**：
orca 服务端 `Online: 175731b8… (btagent-win10)`；AsyncRAT 服务端 Clients 列表出现 `10.0.2.2:6606`，
右下角弹「AsyncRAT Connected」。

## 2. 检测结果

| 环节 | orca | AsyncRAT |
|---|---|---|
| net_sensor 命中 | **2 条 / 40 分** | **2 条 / 40 分** |
| `proc_from_suspect_dir`（事件驱动） | 18:56:34 `BlueTeamLab.exe`（Downloads） | 19:03:26 `asyncrat_client.exe`（Downloads） |
| `suspect_path`（轮询） | 18:58:44 `…\Temp\<rand>\BlueTeamLab.exe → 10.0.2.2:3010` | 19:03:31 `asyncrat_client.exe → 10.0.2.2:6606` |
| `memscan`（标称 7 条规则） | **0 命中**（53 进程 / 525 MB / 160.6 s） | **0 命中**（50 进程 / 487 MB / 174.1 s） |
| LLM 研判 | 未执行（VM 无 llama-server，`LLM=False`） | 同 |
| 结果文件 | `logs\vbox\lab\final_ns_events.jsonl`、`final_ns_lab.log`、`final_memscan_*.json` | 同 |

事件原文（4 条）：
```
18:56:34 score=40 ["proc_from_suspect_dir"] BlueTeamLab.exe(1524)  新进程从非常规目录启动（事件驱动）：C:\Users\bt\Downloads\BlueTeamLab.exe
18:58:44 score=40 ["suspect_path"]          BlueTeamLab.exe(340)  -> 10.0.2.2:3010  可执行文件位于非常规目录：%TEMP%\3Nru…\BlueTeamLab.exe
19:03:26 score=40 ["proc_from_suspect_dir"] asyncrat_client.exe(1400) 新进程从非常规目录启动（事件驱动）：C:\Users\bt\Downloads\asyncrat_client.exe
19:03:31 score=40 ["suspect_path"]          asyncrat_client.exe(1400) -> 10.0.2.2:6606 可执行文件位于非常规目录：C:\Users\bt\Downloads\asyncrat_client.exe
```

## 3. 结论与缺口（按严重程度）

### ① 连接层规则对这两个 C2 **全部失效**（严重）
- 端口 3010 / 6606 都不在 `HIGH_RISK_PORTS` / `SOFT_PORT_HINTS`；
- `rare_port` 只在**远端为非私网 IP** 时才生效，本次远端是 `10.0.2.2`（私网）→ 不生效；
- `periodic_beacon` 同样要求 `not _is_private(ip)` → 不生效；
- `port_fanout`/`conn_burst` 也不满足（单条长连接）。
- ⇒ 本次两条命中**都来自「可执行文件在非常规目录」**。把同样样本放到 `C:\Tools\..`、
  `C:\Program Files\..` 等非 `SUSPECT_PATH_HINTS` 目录，**不会有任何告警**。
- 建议：契约里「进程→公网/非常规端口」是主判据，但**私网 C2（10.x/192.168.x）不能直接豁免**；
  至少给「非常规端口 + 私网 + 非常规进程」一个弱组合分（当前是 0 分）。

### ② memscan 对这俩样本完全无感（严重，尤其「高隐蔽」）
- 现有 7 条规则：mimikatz-krbtgt / mimikatz-driver / meterpreter / cobaltstrike /
  powershell-offsec / amsi-bypass / webshell-eval。
- **没有 .NET 托管 RAT（AsyncRAT）特征**，也**没有 Electron/Node(JS) C2（orca）特征**；
- 「高隐蔽内存 C2」这一侧：`memscan` 0 命中 —— 内存层当前不是防线。
- 建议（规则层补，不改行为）：加 `asyncrat`（如 `AsyncRAT`、`AsyncClient`、`.recieve` 等字符串）、
  `orca/electron-c2`（如 `node-machine-id`+`WebSocket` 组合、`machineIdSync`）等规则，
  并且**优先只扫私有提交内存**（`include_images=false` 已是默认）以免 DLL 镜像误报。

### ③ 自动「良性基线」把两个 C2 学成了「已确立良性」（严重，安全语义）
`logs\benign_profile.json`（测试后）：
```json
"blueteamlab.exe|3010|TCP":     {"hits": 79,  "benign": 0, "attack": 0}
"asyncrat_client.exe|6606|TCP": {"hits": 301, "benign": 0, "attack": 0}
```
- 升格门槛 `BASELINE_MIN_HITS = 8`；一旦 `established`，命中就把分值
  `min(score × 0.25, 12)`（`BASELINE_SCALE`/`BASELINE_MAX_SCORE`）= **12 分 < 阈值 30** → 之后不再出事件。
- 根因：本次 `LLM=False`，`record_verdict()` 从未被调用 → 基线看到的是「从未判为攻击」，
  于是把 C2 的 (进程→端口) 学成了良性。**「没被否定」≠「已证明良性」**。
- 建议：`establish` 至少要满足「`benign` 判定 ≥ N 次」（例如 3 次），或者只有 `route=auto_benign`
  （带模型/置信度背书）才允许升格；无判定（skipped）时只累计 hits，不升格。
  **→ 2026-12-23 已修**：`PatternStat.established` 新增 `benign >= BASELINE_MIN_BENIGN (2)` 硬门槛，
  无正向良性判定就永不升格（`security/confidence.py`，自检 23/23）。

### ④ 冷启动首次 `proc_watch` 事件订阅 25 s 超时（中）
- 第一次起 `net_sensor`（18:45:59）：`WARNING 事件订阅不可用（等待 READY 超时）→ 退回纯轮询`，
  26 s 后才失败 → 本次最有价值的那条规则 `proc_from_suspect_dir` 会缺席；
- 重启 net_sensor 后：`进程创建事件订阅已就绪（WMI 服务侧，延迟约 2s）`。
- 根因：`proc_watch.ProcessWatcher.start(ready_timeout=25.0)` 等 PowerShell 子进程打 `READY`，
  **VM 首次启动 PowerShell 超过 25 s**。
- 建议：把 `ready_timeout` 调大（如 60 s）或在 `net_sensor` 里对失败重试一次。

### ⑤ 本次只测了「规则层 + 内存扫描」，模型层未参与
VM 内无 llama-server，`LLM=False`、`通知=False`；`verdict/severity/告警/事件响应` 未验证。
要让模型层参与，需要把 `llama-server` 暴露到 `10.0.2.2:<port>`（或宿主机起模型后反向代理），
并给 `agent/llm_router` 配线上/本地端点。

## 4. 复现步骤（摘要）

```powershell
# 1) orca 构建（宿主）
$env:ORCA_GATEWAY = "ws://10.0.2.2:3010"
node C:\lab\orca\utils\builder.js BlueTeamLab            # -> C:\lab\orca\builds\BlueTeamLab\BlueTeamLab.exe

# 2) AsyncRAT 构建（在 VM 内跑 Builder GUI，UIA 自动化完成）
#    C:\bt\lab\AsyncRAT\AsyncRAT.exe -> Start AsyncRAT -> Clients 右键 BUILDER
#    Connection: IP=10.0.2.2, Port=6606 ; Build -> 保存 -> Done!
#    产物 C:\bt\lab\AsyncRAT\AsyncClient.exe

# 3) C2 服务端
node D:\...\logs\vbox\lab\orca_server.mjs            # 宿主 0.0.0.0:3010
# AsyncRAT 服务端在 VM 内监听 0.0.0.0:6606，宿主加 NAT 转发：
VBoxManage controlvm btagent-win10 natpf1 "async_c2,tcp,127.0.0.1,6606,,6606"

# 4) VM 内起响应系统（规则层）
#    C:\bt\venv\Scripts\python.exe C:\bt\blue-team-agent\tools\net_sensor.py --loop --interval 5 --heartbeat 10 \
#        --out C:\bt\lab\out\ns_events.jsonl --log-file C:\bt\lab\out\ns_lab.log

# 5) 运行样本（Downloads 目录下），等 20~60 s，收 ns_events.jsonl / ns_lab.log / memscan_*.json
```

## 5. 本次测试遗留/未做的
- 未把样本放「正规安装目录」重测（那会验证缺口 ① 的严重性）。
- 未对 `net_sensor --llm` 做（VM 无模型）。
- 未验证告警通道（`--notify` toast / 邮件）在新样本上的表现。
- 其它可能有用的事实：net_sensor 心跳 `发现 16 条 / 因冷却跳过 17 次` 是每次轮询重复计数的口径，
  事件文件去重后只有 4 条；进程事件 152 个（非常规目录 5 个）。
