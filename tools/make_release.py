#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/make_release.py — 打发布包（只用 git 跟踪的文件，不含生成物/日志/模型）。

    python tools/make_release.py                 # 读 VERSION，产出 dist/
    python tools/make_release.py --version 1.3.0

产物：
    dist/blue-team-agent-v<ver>.zip      源码包（git archive HEAD）
    dist/blue-team-agent-v<ver>.zip.sha256
    dist/RELEASE_v<ver>.md               发布说明（内嵌到 GitHub Release）

为什么用 `git archive` 而不是 zip 整个目录：
  · 只包含**已提交**且 git 跟踪的文件（logs/ outputs/ data/*.jsonl 等被 .gitignore 排除的不进来）；
  · 行尾按 .gitattributes 规范化，产物可复现。
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"

NOTES_HEAD = """# blue-team-agent v{ver}

## 亮点

- **主机防御层（本轮新增）**
  - `ids/` 报文级通用 IDS：11 条行为/统计规则（信标、扫描、DGA、DNS 隧道、外传、TLS 无 SNI、横向、IOC…）
  - `firewall/` 接口式防火墙联动：`netsh`/`iptables`/`nftables`/`ufw`/`http_api`/`plan` + `BlockManager`
    （高置信门槛、**同目标多规则累积打分**、TTL 自动撤销、保护名单、审计、回滚）
  - `p2p/` 无源化多主机联动：无中心协调器，HMAC + 防重放，反熵 gossip 同步 IOC / 入侵状态 / 动作执行
  - `soceng/` 社工投递面防御：`.lnk` 命令行解析、双扩展名/RLO/宏/压缩包/镜像、钓鱼 URL、U 盘 autorun
  - `memscan/` 增加结构级启发式（内存私有页 PE 映像、.NET `BSJB` 元数据）
- **蓝队 Agent**：Qwen2.5-3B-Instruct + QLoRA（单卡 8GB 显存可训可推），llama.cpp 部署
- **动作安全**：PDCERF 动作层 + G1–G5 准入闸门 + 两阶段确认 + 不可逆动作暂停 + 全量审计
- **抗幻觉**：RAG 接地校验 + 编造判据检测 + 机制级推理审计
- **既有平台能力**：MCP、安全工具发现/绑定、多主机 mesh、KAPE 取证、沙箱静态分析、树莓派旁路 IDS

## 验证状态

| 项 | 结果 |
| --- | --- |
| 模块自检（`tools/selftest_summary.py`） | 11 个模块 **266 项全过** |
| 端到端联动（`tools/smoke_host_defense.py`） | **10 / 10**（IDS→封禁→P2P→对端封禁→TTL 撤销） |
| 传感器自检（`tools/net_sensor.py --selftest`） | 32 / 32 |
| 事件源（`tools/proc_watch.py`） | 4 / 4 |
| 虚拟机 | VirtualBox Win10 22H2 / Win11 24H2 真机测试通过 |

## 安装 / 快速开始

```powershell
.\start.bat                  # 一键启动（菜单）
.\start.bat 1                # 环境自检 + 全量模块自检
.\start.bat 2                # IDS 实时抓包 + 自动封禁

python -m venv .venv
.\\.venv\\Scripts\\python.exe -m pip install -r requirements.txt
.\\.venv\\Scripts\\python.exe tools/selftest_summary.py     # 全模块自检汇总
python tools/smoke_host_defense.py                             # 联动冒烟
```

常用命令：

```powershell
python -m ids.cli sniff --seconds 60 --out logs\\ids_hits.jsonl
python -m ids.cli sniff --seconds 60 --block          # 高置信检出自动封禁
python -m firewall.cli backends / status / block / unblock / expire
python -m p2p.cli node --id host-a --port 8200 --peers peers.json
python -m soceng.cli attach "发票.pdf.lnk" --json
```

## 文档

- [`README.md`](README.md) — 一页看懂优势与用法
- [`docs/HOST_DEFENSE.md`](docs/HOST_DEFENSE.md) — 主机防御层设计与阈值
- [`docs/DEVELOPMENT_REPORT.md`](docs/DEVELOPMENT_REPORT.md) — 完整开发报告（含实验与踩坑）

## 安全边界

本系统是**研判与响应加速器**，不是查杀引擎：行为检测对「伪装成正常 HTTPS 的低速 C2」有限，
必须与连接级传感器、内存扫描、IOC 情报叠加；默认 `plan` 后端只出计划不动系统防火墙；
`p2p` 用对称密钥 HMAC（密钥泄漏等于节点身份被冒用）；`soceng` 只做静态判据，不脱壳不模拟执行。
"""


def _git(*args: str) -> str:
    out = subprocess.run(["git", *args], cwd=str(ROOT), capture_output=True, text=True,
                         encoding="utf-8", errors="replace")
    if out.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} 失败：{out.stderr.strip()}")
    return out.stdout.strip()


def read_version(override: Optional[str] = None) -> str:
    if override:
        return override.lstrip("v")
    p = ROOT / "VERSION"
    if p.exists():
        return p.read_text(encoding="utf-8").strip().lstrip("v")
    return "0.0.0"


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description="打发布包")
    ap.add_argument("--version", default=None)
    ap.add_argument("--ref", default="HEAD", help="git ref（默认 HEAD）")
    args = ap.parse_args(argv)
    ver = read_version(args.version)

    DIST.mkdir(parents=True, exist_ok=True)
    zip_path = DIST / f"blue-team-agent-v{ver}.zip"
    if zip_path.exists():
        zip_path.unlink()

    # git archive：只含已提交且被跟踪的文件，行尾按 .gitattributes 规范化
    prefix = f"blue-team-agent-v{ver}/"
    proc = subprocess.run(["git", "archive", "--format=zip", f"--prefix={prefix}",
                           "-o", str(zip_path), args.ref],
                          cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"git archive 失败：{proc.stderr.strip()}")

    data = zip_path.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    (DIST / f"{zip_path.name}.sha256").write_text(f"{sha}  {zip_path.name}\n", encoding="utf-8")
    notes = DIST / f"RELEASE_v{ver}.md"
    notes.write_text(NOTES_HEAD.format(ver=ver), encoding="utf-8")

    print(f"版本      : v{ver}")
    print(f"包        : {zip_path}  ({len(data) / 1024:.1f} KB)")
    print(f"sha256    : {sha}")
    print(f"发布说明  : {notes}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
