#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/gh_whoami.py — 检查 git 凭据库里的 GitHub 令牌是否可用于 API（不打印令牌）。"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_github import token_from_git  # noqa: E402


def main() -> int:
    tok = token_from_git()
    if not tok:
        print("git 凭据库里没有 github.com 的令牌")
        return 1
    print(f"凭据库里有令牌（长度 {len(tok)}，前缀 {tok[:4]}…）")
    req = urllib.request.Request("https://api.github.com/user", headers={
        "Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json",
        "User-Agent": "blue-team-agent-check/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
        print(f"API 可用：login={d.get('login')}")
        scopes = r.headers.get("X-OAuth-Scopes") or "(fine-grained / 不返回 scopes)"
        print(f"scopes: {scopes}")
        return 0
    except urllib.error.HTTPError as exc:
        print(f"API 失败 HTTP {exc.code}: {exc.read().decode('utf-8', 'replace')[:200]}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
