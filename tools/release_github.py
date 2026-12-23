#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/release_github.py — 用 GitHub REST API 创建 Release 并上传发布包。

**不硬编码任何令牌**：只从环境变量读（`GITHUB_TOKEN` / `GH_TOKEN`）。

用法（令牌由你自己在终端里设，不要写进文件）：
    $env:GITHUB_TOKEN = "<你的 PAT>"
    python tools/release_github.py --tag v1.3.0

令牌权限：
    * Classic PAT：`repo`（私有库）或 `public_repo`（公开库）
    * Fine-grained PAT：目标仓库的 `Contents: Read and write`

做的事：
    1. 解析 repo = git remote `origin` 的 owner/name（或 --repo 指定）
    2. POST /repos/{owner}/{repo}/releases          （已存在同 tag 则复用）
    3. POST uploads.github.com/.../assets?name=...  （已存在同名资产则跳过）
    4. 打印 Release 页面 URL
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

ROOT = Path(__file__).resolve().parents[1]
API = "https://api.github.com"
UPLOADS = "https://uploads.github.com"


def _req(method: str, url: str, token: str, *, data: Optional[bytes] = None,
         ctype: str = "application/json", timeout: float = 120.0) -> tuple:
    """返回 (status, 解析后的 json 或 文本)。"""
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "blue-team-agent-release/1.0",
        "Content-Type": ctype,
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(body) if body.strip().startswith("{") or
                                 body.strip().startswith("[") else body)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(body)
        except Exception:  # noqa: BLE001
            return exc.code, body


def detect_repo() -> str:
    out = subprocess.run(["git", "remote", "get-url", "origin"], cwd=str(ROOT),
                         capture_output=True, text=True, encoding="utf-8", errors="replace")
    url = out.stdout.strip()
    m = re.search(r"github\.com[:/](?P<owner>[^/]+)/(?P<repo>[^/.]+)(?:\.git)?$", url)
    if not m:
        raise SystemExit(f"无法从 origin 解析 GitHub 仓库：{url!r}（用 --repo 指定）")
    return f"{m.group('owner')}/{m.group('repo')}"


def read_version() -> str:
    p = ROOT / "VERSION"
    return p.read_text(encoding="utf-8").strip().lstrip("v") if p.exists() else "0.0.0"


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description="GitHub Release 创建 + 发布包上传")
    ap.add_argument("--repo", default=None, help="owner/name（默认读 origin）")
    ap.add_argument("--tag", default=None, help="tag（默认 v<VERSION>）")
    ap.add_argument("--asset", action="append", default=None,
                    help="要上传的文件（可多次；默认 dist/blue-team-agent-v<ver>.zip 及其 .sha256）")
    ap.add_argument("--notes", default=None, help="发布说明 md（默认 dist/RELEASE_v<ver>.md）")
    ap.add_argument("--target", default="main", help="tag 指向的分支（默认 main）")
    ap.add_argument("--draft", action="store_true")
    ap.add_argument("--prerelease", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    if not token:
        print("缺少环境变量 GITHUB_TOKEN / GH_TOKEN（令牌只从环境变量读，不写文件）",
              file=sys.stderr)
        return 2

    ver = read_version()
    repo = args.repo or detect_repo()
    tag = args.tag or f"v{ver}"
    notes_path = Path(args.notes) if args.notes else (ROOT / "dist" / f"RELEASE_v{ver}.md")
    body = notes_path.read_text(encoding="utf-8") if notes_path.exists() else f"v{ver}"
    assets = args.asset or [str(ROOT / "dist" / f"blue-team-agent-v{ver}.zip"),
                            str(ROOT / "dist" / f"blue-team-agent-v{ver}.zip.sha256")]

    print(f"repo={repo} tag={tag} 资产={len(assets)} 个")
    if args.dry_run:
        for a in assets:
            print(f"  （演练）会上传 {a}")
        return 0

    payload: Dict[str, Any] = {"tag_name": tag, "name": f"blue-team-agent {tag}",
                               "body": body, "draft": bool(args.draft),
                               "prerelease": bool(args.prerelease),
                               "target_commitish": args.target}
    st, res = _req("POST", f"{API}/repos/{repo}/releases", token,
                   data=json.dumps(payload).encode("utf-8"))
    if st == 422:
        st2, res2 = _req("GET", f"{API}/repos/{repo}/releases/tags/{tag}", token)
        if st2 != 200:
            print(f"创建 Release 失败 {st}: {res}", file=sys.stderr)
            return 1
        res = res2
    elif st not in (200, 201):
        print(f"创建 Release 失败 {st}: {res}", file=sys.stderr)
        return 1

    rid = res["id"]
    html = res.get("html_url")
    print(f"Release #{rid} 已就绪：{html}")

    existing = {a["name"] for a in res.get("assets") or []}
    for a in assets:
        p = Path(a)
        if not p.exists():
            print(f"  跳过（文件不存在）：{p}", file=sys.stderr)
            continue
        if p.name in existing:
            print(f"  已存在，跳过：{p.name}")
            continue
        ctype = "application/zip" if p.suffix == ".zip" else "text/plain"
        st, out = _req("POST",
                       f"{UPLOADS}/repos/{repo}/releases/{rid}/assets?name={p.name}",
                       token, data=p.read_bytes(), ctype=ctype, timeout=600.0)
        if st not in (200, 201):
            print(f"  上传 {p.name} 失败 {st}: {out}", file=sys.stderr)
            return 1
        print(f"  已上传 {p.name}（{p.stat().st_size / 1024:.1f} KB）")

    st, res = _req("GET", f"{API}/repos/{repo}/releases/{rid}", token)
    if st == 200:
        print("资产：", ", ".join(f"{a['name']}({a['size'] / 1024:.1f}KB)"
                                  for a in res.get("assets") or []))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
