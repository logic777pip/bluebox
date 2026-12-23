# VirtualBox 虚拟机部署与测试（Windows 10 / Windows 11）

本系统**不在本机部署/测试**，全部在 VirtualBox 虚拟机里验证。
脚本位于 `deployment/vbox/`，全部为 ASCII 以免 PowerShell 5.1 代码页问题。

## 文件

| 文件 | 作用 |
| --- | --- |
| `vbox_windows.ps1` | 宿主侧驱动：create / install / wait / push / test / status / destroy / deploy |
| `guest_run_tests.ps1` | 客机侧脚本：解包 → 装 Python（按用户，无需管理员）→ venv → 离线 wheel 装依赖 → 跑全部自检 + 真实探测 → 写 `C:\bt\results_summary.json` |
| `guest_keystrokes.ps1` | 兜底：Guest Additions 不可用时逐字符键入客机控制台（含 Enter / 截图） |
| `receiver.py` | 备用通道：接收客机经 NAT 网关 `10.0.2.2` 上传的结果（客机无网卡驱动时用不到） |
| `../../logs/vbox/<vm>/` | 部署日志、结果 JSON、截图 |

## 用法（Windows 11）

```powershell
# 1) 创建 VM（EFI + TPM 2.0 + Secure Boot 密钥 + 动态磁盘）
powershell -ExecutionPolicy Bypass -File deployment\vbox\vbox_windows.ps1 -Os win11 -Action create

# 2) 无人值守安装（autounattend + Guest Additions），约 25~45 分钟
powershell -ExecutionPolicy Bypass -File deployment\vbox\vbox_windows.ps1 -Os win11 `
    -Action install -Iso D:\iso\win11_eval_24h2.iso

# 3) 等客机就绪（Guest Additions 能接 guestcontrol 命令）
powershell -ExecutionPolicy Bypass -File deployment\vbox\vbox_windows.ps1 -Os win11 -Action wait

# 4) 推送（项目 zip + guest_run_tests.ps1 + python 安装包 + 离线 wheels）
powershell -ExecutionPolicy Bypass -File deployment\vbox\vbox_windows.ps1 -Os win11 -Action push

# 5) 在客机内跑全部自检与真实探测，并把结果拉回 logs\vbox\btagent-win11\
powershell -ExecutionPolicy Bypass -File deployment\vbox\vbox_windows.ps1 -Os win11 -Action test

# 查看状态 / 删除
powershell -ExecutionPolicy Bypass -File deployment\vbox\vbox_windows.ps1 -Os win11 -Action status
powershell -ExecutionPolicy Bypass -File deployment\vbox\vbox_windows.ps1 -Os win11 -Action destroy
```

Windows 10 同理：`-Os win10 -Iso <Win10 ISO>`（Windows 10 不需要 TPM 2.0）。

## 镜像来源

* **Windows 11 Enterprise Evaluation 24H2**（官方直链）：
  `https://go.microsoft.com/fwlink/?linkid=2289031`
  → `26100.1742.240906-0331.ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso`
* Windows 10 评估版/消费者版 ISO 已随 Win10 EOL 从微软官网下架，需自备合法镜像。

## 实测踩过的坑（Win11 24H2 评估版）

1. **`unattended install` 的 hostname 必须是 FQDN**：`--hostname=btagent-win11` 报
   `Incomplete hostname` → 脚本里改为 `<vm>.local`。
2. **首次开机 Guest Additions 的 `VBoxService` 未启动**（`GuestAdditionsRunLevel=1`，
   `sc query VBoxService` → `STOPPED, WIN32_EXIT_CODE=1077`），`guestcontrol` 报
   “The guest execution service is not ready (yet)”。
   解决：在客机里以管理员启动 `sc start VBoxService`（或用 `guest_keystrokes.ps1` 触发 UAC 后敲入），
   或重启一次客机 —— 实测重启后 VBoxService 会自启动（`GuestAdditionsRunLevel=2`）。
3. **`guestcontrol copyto/copyfrom` 的目标要作为位置参数**（VBox 7.2）：
   `copyto --username=u --password=p <host-src> <guest-dst>`；
   用 `--target-directory=...` 会报 “Destination ... already exists and is a directory”。
4. **Win11 评估版自带 e1000 网卡无驱动**（任务栏地球图标）：客机 NAT 不可用，
   pip 不能联网 → 脚本改用**宿主机预下载的 wheel**（`logs\vbox\cache\wheels`）离线安装。
5. **评估版过期**（ISO 为 2024-09 版，90 天有效期）：水印提示 `Windows License is expired`，
   运行约 1 小时后会自动关机（`Shutting down`）。测试脚本应在启动后尽快跑完；需要重测时
   `VBoxManage startvm <vm> --type headless` 重新开机即可。
6. **`keyboardputstring` 对长字符串会丢字符/空格**：兜底键入改为逐字符 + SPACE 扫描码；
   `Ctrl+C` 扫描码是 `1d 2e ae 9d`（`03 83` 是数字键 2）。
7. **`guestcontrol copyfrom` 不截断已存在的宿主文件**：新内容覆盖前 N 字节、旧尾巴残留
   → 拉取前先 `Remove-Item` 目标文件（`vbox_windows.ps1` 的 pull 段已这样做）。
8. **VM 的 venv 需要 numpy**：`agent` 包 import 链（agent.py → rag.embed）依赖 numpy；
   只装 pyyaml/psutil 时 `agent.llm_router`/`integration`/`actions` 的闭环测试会以
   `ModuleNotFoundError: No module named 'numpy'` 失败 → 离线 wheel 里已加入 numpy。

## 实测结果（Windows 11 Enterprise Evaluation 24H2，build 26100.1742）

* 客机识别：`security/win_compat.py --info` → `family=windows11`，`friendly_name=Windows 11 24H2 (build 26100.1742)`，
  注册表 `ProductName` 实际写的是 `Windows 10 Enterprise Evaluation`（验证了「按 build 判定、不信 ProductName」）。
* 自检 **12/12 通过**：win_compat / enterprise_policy / actions / integration / mesh / provision /
  llm_router / notify / lowlevel / memscan / incident / smoke_wiring。
* 探测：
  * `lowlevel.cli scan` 第 1 次 `first_run=true` 建基线（Secure Boot=enabled，DMA 保护/HVCI 在 VBox 里为 unknown），
    第 2 次 `first_run=false` 差分 0 发现；
  * `memscan.cli tools`：WinPmem/Volatility/AVML 均未安装（如实 unavailable）；
  * `memscan.cli scan`：43 进程 / 601 MB 私有内存 / 47 s / **0 发现**（82 个进程因权限/PPL 被跳过）。
* `smoke_wiring`：verdict=attack、severity=HIGH、动作经执行层、证据库 4 条 + manifest、
  VSS 备份计划（dry_run）生成、邮件告警 dry-run（配置占位时依然成功，detail 里注明缺 smtp_host/收件人）。

### 第一次 VM 实测暴露并修复的两个真问题

1. **内存扫描误报 + 过慢**：规则 `agent-token`（`procdump`/`MiniDumpWriteDump`/`lsass.exe` 子串）
   在几乎所有进程命中（DLL 镜像里 `dbghelp.dll` 导出 `MiniDumpWriteDump`），且扫镜像区让一次扫描耗 **477 s**。
   修法：`winmem.scan_process/scan_system` 新增 `include_images`（默认 **False**，只扫私有提交内存）；
   删除该规则；`amsi-bypass` 只保留 `amsiInitFailed`；`detect_rwx` 改默认 `false`（V8/Chromium JIT 合法 RWX）。
   修后：477 s → **47 s**，误报 **0**。
2. **邮件 dry-run 被占位配置挡住**：`EmailAlert.send()` 原来先 `validate()` 再判 `dry_run`，
   占位 `notify/config.yaml`（空 smtp_host/收件人）导致演练返回 ok=False。
   修法：`dry_run` 判断提前，仍做校验但只把缺失项写进 `detail`，返回 ok=True/dry_run=True。

## 用法（Windows 10，含 BIOS/中文参数）

Windows 10 默认走 **BIOS + zh_CN/CN/China Standard Time**（脚本内已按 `-Os win10` 设默认值）：

```powershell
# 1) 创建 VM（BIOS 固件，不建 TPM/EFI）
powershell -ExecutionPolicy Bypass -File deployment\vbox\vbox_windows.ps1 -Os win10 `
    -VmName btagent-win10 -VmDir D:\vbox-vms -Action create

# 2) 无人值守安装（zh_CN / CN / China Standard Time）
powershell -ExecutionPolicy Bypass -File deployment\vbox\vbox_windows.ps1 -Os win10 `
    -VmName btagent-win10 -VmDir D:\vbox-vms -Locale zh_CN -Country CN `
    -TimeZone "China Standard Time" -Iso D:\iso\Win10_22H2_Chinese_Simplified_x64v1.iso -Action install

# 3)~5) 同 Win11：-Action wait / push / test
powershell -ExecutionPolicy Bypass -File deployment\vbox\vbox_windows.ps1 -Os win10 `
    -VmName btagent-win10 -VmDir D:\vbox-vms -Action test
```

镜像：`D:\iso\Win10_22H2_Chinese_Simplified_x64v1.iso`
（5.68 GB / 6,096,424,960 B，SHA-256 `D485D370406CBCB68959718817BD12ED87E537A14C885F84962E07136FC4A049`）。

## 实测踩过的坑（Windows 10 22H2 中文版）

1. **EFI + en_US 装到 98% 会卡死**：`正在准备要安装的文件 (98%)` 停留 40 分钟，
   VDI 大小完全不动（10,047,455,232 B）而 CPU 仍满载；ISO 本身校验（UDF 完整、install.wim 4835 MiB）无误。
   换 **BIOS 固件 + zh_CN/zh_CN 区域** 后同一 ISO 顺利装完（22% → 66% → 90% → 98% → 越过）。
   教训：**改固件/区域参数比怀疑镜像更有效**；判断「卡死 or 只是慢」要同时看
   `VDI 大小 + mtime`（`Get-Item`）与 `VBoxHeadless` 进程 CPU 增量（20 s 采样）。
   *注意：进程名是 `VBoxHeadless`（headless 启动），不是 `VirtualBoxVM`。*
2. **无人值守安装全程约 75 分钟**（00:35 开始 → 01:50 桌面）：安装 40 min + 首次 OOBE/specialize 30 min
   （会在「准备就绪」屏停很久，**别以为是卡死**，CPU 高 + VDI 增长即仍在工作）。
   桌面上会出现「正在搜索显示器驱动程序」通知（没装 Guest Additions 前的正常提示），
   语言栏显示 ENG（因为系统语言 zh-CN 但键盘 en-US）。
3. **首次进桌面后 `GuestAdditionsRunLevel` 先到 3，但 `guestcontrol` 仍报
   “The guest execution service is not ready (yet)”** —— 与 Win11 同一问题，必须重启客机。
   这次三条常见路径**都不通**：
   * `controlvm keyboardputscancode`（Win+R / Ctrl+Esc / 单按 Win 键）**在 headless 虚拟机上没有效果**
     （屏幕时间戳在刷新，说明画面是活的 —— 是键盘事件没投递进客机）；
   * `controlvm acpipowerbutton` 等 150 s 仍是 `VMState=running`（客机不响应电源键）；
   * 最终用 `controlvm poweroff` + `startvm <vm> --type headless` 完成重启；
     硬关机后首次开机约 **8 分钟**（会自动做脏盘检查），`RunLevel` 从 0 → 1 → 2，
     到 2 后 `guestcontrol` 立刻可用（`echo BT_READY` 收到）。
   教训：**headless 虚拟机别指望键盘注入兜底 —— 要重启用 `poweroff` + `startvm`**。
4. **Legacy BIOS 下 Secure Boot 注册表键不存在** → `lowlevel` 正确报 `secure_boot: "unknown"`
   （不是 `disabled`），`dma_protection`/`hvci` 同样 `unknown`；`win_compat --info`
   的 `notes` 会明确写出「Legacy BIOS 无 SecureBoot 键；内核 DMA 保护需 1803+」。
5. **Windows 10 仍有 WMIC**：`capabilities.wmic = true`（Win11 24H2 为 false），
   但代码路径仍统一走 PowerShell CIM，不依赖 wmic。

## 实测结果（Windows 10 家庭版 22H2，build 19045.2965，zh-CN）

* 客机识别：`family=windows10`，`friendly_name=Windows 10 22H2 (build 19045.2965)`，
  `raw_product_name=Windows 10 Home`，`edition=Core`，`installation_type=Client`，
  `os_caption=Microsoft Windows 10 家庭版`，`secure_boot_state=key-absent`，
  Python 3.10.11 (64 bit, MSC v.1929)。
* `capabilities`：lowlevel_usb/dma/dma_posture/firmware/hvci 全 true；`memscan_userland=true`；
  `shadow_copy`/`powershell`/`wmic`/`firewall_netsh`/`event_log_wevtutil`/`email_alert`/`online_api` 全 true。
* **自检 12/12 通过（全部 exit 0）**：win_compat / enterprise_policy / actions / integration / mesh /
  provision / llm_router / notify / lowlevel / memscan / incident / smoke_wiring。
  客机内 selftest 通过数：win_compat 21/21、lowlevel 15/15、memscan 21/21、incident 34/34、
  notify 19/19、smoke_wiring 10/10。
* 探测（5/5 exit 0）：
  * `lowlevel.cli scan`：第 1 次 `first_run=true` 建基线（`posture`: secure_boot/dma_protection/hvci 均 `unknown`，
    `usb_devices=0`、`pci_devices=8`、`boot_hashes=5`），第 2 次 `first_run=false` 差分 **0 发现**；
  * `memscan.cli tools`：WinPmem/Volatility/AVML 均 unavailable（如实报）；
  * `memscan.cli scan`：**27 进程 / 247.8 MB / 36.8 s / 0 发现**（95 个进程因权限或 PPL 跳过，
    `debug_privilege=true`）。
* `smoke_wiring`：verdict=attack / severity=HIGH / 动作过执行层 / 证据库 4 条 + manifest /
  VSS 备份计划（dry_run，6 个目标）/ 邮件告警 dry-run ok（缺 smtp_host、recipients 写入 detail）。
* 结果文件：`logs\vbox\btagent-win10\{results_summary.json, guest-results\, guest-logs\}`。
* VM 配置：2 vCPU / 4 GB / 40 GB 动态盘（实际 VDI 约 11 GB），BIOS 固件、NAT 网卡 82540EM、VMSVGA。
  安装与 OOBE 全程无人工介入（autounattend 自动建用户 `bt` + 自动登录）。

## 客机内执行的检查

`guest_run_tests.ps1` 依次运行（均带 `PYTHONIOENCODING=utf-8` / `PYTHONUTF8=1`）：

| 项 | 命令 |
| --- | --- |
| Windows 10/11 适配 | `security\win_compat.py --selftest --json ...` |
| 企业白名单 | `security\enterprise_policy.py --selftest --json ...` |
| 动作/执行层 | `-m actions.selftest` |
| 集成层/MCP | `-m integration.selftest` |
| 多主机 mesh | `-m mesh.selftest` |
| 部署档案 | `deployment\provision.py selftest --json ...` |
| 线上 API 总控 | `-m agent.llm_router --selftest` |
| 邮件告警 | `-m notify.cli selftest --json ...` |
| 系统-1 层检测 | `-m lowlevel.cli selftest --json ...` |
| 内存扫描 | `-m memscan.cli selftest --json ...` |
| 事件响应 | `-m incident.cli selftest --json ...` |
| 接线冒烟 | `tools\smoke_wiring.py --json --out logs\smoke_wiring.json` |

以及真实探测（在干净的测试 VM 内，不碰宿主机）：

* `lowlevel.cli scan` 两次 —— 第 1 次只建基线，第 2 次按差异报警；
* `memscan.cli tools` / `memscan.cli scan`；
* `win_compat.py --info`（确认被识别为 Windows 11 / 10 家族与 build）。
