#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""taskhub/cli.py — 命令行入口。

用法：
    python -m taskhub.cli init            生成 taskhub/config.yaml 与 keys/oakridge_task.key
    python -m taskhub.cli serve           启动任务接受接口
    python -m taskhub.cli selftest        运行自检（含 NIST GCM 向量、信封/鉴权/接口端到端）
    python -m taskhub.cli token           打印当前预共享令牌（用于填 oakridge 的 bluebox.token）
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def _project_root() -> Path:
    return Path(__file__).resolve().parents[1]


def cmd_init(args) -> int:
    from .config import DEFAULT_CONFIG, DEFAULT_YAML, TaskHubConfig, ensure_key

    cfg_path = Path(args.config) if args.config else DEFAULT_CONFIG
    if cfg_path.exists() and not args.force:
        print(f"[init] 配置已存在：{cfg_path}（--force 覆盖）")
    else:
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(DEFAULT_YAML, encoding="utf-8")
        print(f"[init] 写入配置：{cfg_path}")
    cfg = TaskHubConfig()
    tok = ensure_key(cfg, force=args.force)
    print(f"[init] 密钥文件：{cfg.resolve(cfg.key_file)}")
    print(f"[init] 令牌（填到 oakridge 的 bluebox.token）：{tok[:8]}…（完整值见密钥文件）")
    return 0


def cmd_token(_args) -> int:
    from .config import load_config, load_token
    print(load_token(load_config()))
    return 0


def cmd_serve(args) -> int:
    from .server import serve
    return serve(args.config, host=args.host, port=args.port)


def cmd_selftest(_args) -> int:
    from .selftest import run_selftest
    return run_selftest()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m taskhub.cli", description="bluebox 任务接受接口")
    sub = p.add_subparsers(dest="cmd")

    sp = sub.add_parser("init", help="生成配置与密钥")
    sp.add_argument("--config", default=None)
    sp.add_argument("--force", action="store_true")
    sp.set_defaults(fn=cmd_init)

    sp = sub.add_parser("serve", help="启动任务接受接口")
    sp.add_argument("--config", default=None)
    sp.add_argument("--host", default=None)
    sp.add_argument("--port", type=int, default=None)
    sp.set_defaults(fn=cmd_serve)

    sub.add_parser("token", help="打印预共享令牌").set_defaults(fn=cmd_token)
    sub.add_parser("selftest", help="运行自检").set_defaults(fn=cmd_selftest)

    args = p.parse_args(argv)
    if not getattr(args, "fn", None):
        p.print_help()
        return 2
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
