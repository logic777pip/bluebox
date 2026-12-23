#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/gh_commit.py — 用 GitHub Git Data API 把本地 HEAD 同步到远端分支。

为什么需要它：本机 git push 走 HTTPS 时 github.com:443 时通时不通（DNS 解析到
连不上的 IP），而 `api.github.com` 一直很稳。此脚本用 API 完成同样的「提交」：
本地 HEAD 与远端树比对 → 只上传有差异的 blob → 建 tree/commit → 更新 ref。

    python tools/gh_commit.py --token-from-git            # 令牌取自 git 凭据库
    python tools/gh_commit.py --token-from-git --dry-run

⚠ 令牌只从环境变量 GITHUB_TOKEN/GH_TOKEN 或 git 凭据库读，绝不打印、不落盘。
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_github import API, detect_repo, token_from_git  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def api(method: str, path: str, token: str, body: Optional[dict] = None) -> Tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        API + path, data=data, method=method,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28",
                 "User-Agent": "blue-team-agent-sync/1.0", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            txt = r.read().decode("utf-8", "replace")
            return r.status, (json.loads(txt) if txt.strip() else {})
    except urllib.error.HTTPError as exc:
        txt = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(txt)
        except Exception:  # noqa: BLE001
            return exc.code, txt


def local_tree() -> Dict[str, Tuple[str, str]]:
    """{path: (modestr, blob_sha)}，取自本地 HEAD。"""
    out = subprocess.run(["git", "ls-tree", "-r", "HEAD"], cwd=str(ROOT), capture_output=True,
                         text=True, encoding="utf-8", errors="replace").stdout
    d: Dict[str, Tuple[str, str]] = {}
    for line in out.splitlines():
        meta, _, path = line.partition("\t")
        parts = meta.split()
        if len(parts) == 3 and parts[1] == "blob":
            d[path] = (parts[0], parts[2])
    return d


def blob_bytes(sha: str) -> bytes:
    return subprocess.run(["git", "cat-file", "blob", sha], cwd=str(ROOT),
                          capture_output=True).stdout


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description="用 GitHub API 同步本地 HEAD 到远端分支")
    ap.add_argument("--repo", default=None)
    ap.add_argument("--branch", default="main")
    ap.add_argument("--message", default="")
    ap.add_argument("--token-from-git", action="store_true")
    ap.add_argument("--move-tag", default="", help="提交后把该 tag 移到新 commit（如 v1.3.0）")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    if not token and args.token_from_git:
        token = token_from_git()
    if not token:
        print("缺少令牌（GITHUB_TOKEN 或 --token-from-git）", file=sys.stderr)
        return 2
    repo = args.repo or detect_repo()

    st, ref = api("GET", f"/repos/{repo}/git/ref/heads/{args.branch}", token)
    if st != 200:
        print(f"取 ref 失败 {st}: {ref}", file=sys.stderr)
        return 1
    base_commit = ref["object"]["sha"]
    st, commit = api("GET", f"/repos/{repo}/git/commits/{base_commit}", token)
    if st != 200:
        print(f"取 commit 失败 {st}: {commit}", file=sys.stderr)
        return 1
    base_tree = commit["tree"]["sha"]
    st, tree = api("GET", f"/repos/{repo}/git/trees/{base_tree}?recursive=1", token)
    if st != 200:
        print(f"取 tree 失败 {st}: {tree}", file=sys.stderr)
        return 1
    remote = {e["path"]: e["sha"] for e in tree.get("tree", []) if e.get("type") == "blob"}

    local = local_tree()
    upd = sorted(k for k, (_m, s) in local.items() if remote.get(k) != s)
    dele = sorted(k for k in remote if k not in local)
    print(f"repo={repo} branch={args.branch} base={base_commit[:8]}")
    print(f"需更新 {len(upd)}、需删除 {len(dele)}、未变 {len(local) - len(upd)}")
    if args.dry_run:
        print("  更新：", upd[:10], "…" if len(upd) > 10 else "")
        print("  删除：", dele[:10], "…" if len(dele) > 10 else "")
        return 0
    if not upd and not dele:
        print("远端已与本地 HEAD 一致，无需提交")
        return 0

    entries = []
    for path in upd:
        mode, sha = local[path]
        st, blob = api("POST", f"/repos/{repo}/git/blobs", token,
                       {"content": base64.b64encode(blob_bytes(sha)).decode("ascii"),
                        "encoding": "base64"})
        if st not in (200, 201):
            print(f"上传 blob 失败 {path}: {st} {blob}", file=sys.stderr)
            return 1
        entries.append({"path": path, "mode": mode, "type": "blob", "sha": blob["sha"]})
        if len(entries) % 20 == 0:
            print(f"  已上传 {len(entries)}/{len(upd)}")
    for path in dele:
        entries.append({"path": path, "mode": "100644", "type": "blob", "sha": None})

    st, new_tree = api("POST", f"/repos/{repo}/git/trees", token,
                       {"base_tree": base_tree, "tree": entries})
    if st not in (200, 201):
        print(f"建 tree 失败 {st}: {new_tree}", file=sys.stderr)
        return 1
    msg = args.message or subprocess.run(
        ["git", "log", "-1", "--pretty=%s"], cwd=str(ROOT), capture_output=True,
        text=True, encoding="utf-8", errors="replace").stdout.strip()
    st, new_commit = api("POST", f"/repos/{repo}/git/commits", token,
                         {"message": msg, "tree": new_tree["sha"], "parents": [base_commit]})
    if st not in (200, 201):
        print(f"建 commit 失败 {st}: {new_commit}", file=sys.stderr)
        return 1
    st, res = api("PATCH", f"/repos/{repo}/git/refs/heads/{args.branch}", token,
                  {"sha": new_commit["sha"], "force": False})
    if st != 200:
        print(f"更新 ref 失败 {st}: {res}", file=sys.stderr)
        return 1
    print(f"已提交：{new_commit['sha'][:8]}  {msg}")
    print(f"commit url: https://github.com/{repo}/commit/{new_commit['sha']}")

    if args.move_tag:
        tag = args.move_tag
        st_r, _ = api("GET", f"/repos/{repo}/git/ref/tags/{tag}", token)
        if st_r == 200:
            st_t, res_t = api("PATCH", f"/repos/{repo}/git/refs/tags/{tag}", token,
                              {"sha": new_commit["sha"], "force": True})
        else:
            st_t, res_t = api("POST", f"/repos/{repo}/git/refs", token,
                              {"ref": f"refs/tags/{tag}", "sha": new_commit["sha"]})
        if st_t in (200, 201):
            print(f"tag {tag} → {new_commit['sha'][:8]}")
        else:
            print(f"移动 tag 失败 {st_t}: {res_t}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
