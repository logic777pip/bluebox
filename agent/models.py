#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent/models.py — llama.cpp 安全模型「授权目录 + 自动发现」注册表。

一套机制：**默认指向一个授权目录**（`agent/models.yaml: models_dir`），
自动扫描其中的 `*.gguf` 作为可切换模型；换模型 = 往目录里放 GGUF +
`python -m agent.models use <name> --apply`。不需要改代码 / 改 schema。

    python -m agent.models dir                 # 看授权目录（有哪些、在不在）
    python -m agent.models list                # 自动发现的模型 + active
    python -m agent.models use qwen2.5-3b-blue-team-q4_k_m --apply
    python -m agent.models doctor
    python -m agent.models add my-7b --gguf D:/models/xx.gguf --ctx 8192   # 需覆盖启动参数时才用
    python -m agent.models remove my-7b
    python -m agent.models selftest

安全边界（为什么叫「授权目录」）：
  * 只从 `models_dir` / `extra_dirs`（以及环境变量 `BT_MODELS_DIR`）列出的目录里发现模型，
    目录外的文件不会被自动当成模型；
  * 本模块只对 gguf 做 stat（不解析/不执行任何内容）；
  * 真实判定「服务端在跑哪个模型」看 llama-server `/props` 的 `model_path`（`doctor` 比对）。
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "agent" / "models.yaml"
AGENT_CFG = ROOT / "agent" / "config.yaml"
DEPLOY = ROOT / "deployment" / "llamacpp" / "deploy_llamacpp.py"

DEFAULT_REGISTRY: Dict[str, Any] = {
    "models_dir": "deployment/llamacpp/models",   # 授权模型目录（相对项目根或绝对路径）
    "extra_dirs": ["D:/models"],                  # 额外授权目录（不存在则忽略）
    "scan": {"max_depth": 2, "limit": 200},
    "defaults": {"ctx": 4096, "ngl": 99, "port": 8080},
    "active": "qwen2.5-3b-blue-team-q4_k_m",
    "models": [],                                 # 显式条目（同名时优先于自动发现）
}


# --------------------------------------------------------------------------- #
# 读写注册表
# --------------------------------------------------------------------------- #
def _load_yaml(path: Path) -> Dict[str, Any]:
    try:
        import yaml  # noqa: PLC0415
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def _dump_yaml(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        import yaml  # noqa: PLC0415
        text = yaml.safe_dump(data, allow_unicode=True, sort_keys=False)
    except Exception:  # noqa: BLE001
        text = json.dumps(data, ensure_ascii=False, indent=2)
    path.write_text(text, encoding="utf-8")


def _defaults() -> Dict[str, Any]:
    return json.loads(json.dumps(DEFAULT_REGISTRY))


def load_registry(path: Optional[Path] = None) -> Dict[str, Any]:
    """读注册表。**只有文件不存在**才回落到内置默认（不写盘）。"""
    p = Path(path) if path else REGISTRY
    if not p.exists():
        return _defaults()
    reg = _load_yaml(p)
    if not reg:
        return _defaults()
    if not isinstance(reg.get("models"), list):
        reg["models"] = []
    reg.setdefault("models_dir", DEFAULT_REGISTRY["models_dir"])
    reg.setdefault("extra_dirs", [])
    reg.setdefault("scan", dict(DEFAULT_REGISTRY["scan"]))
    reg.setdefault("defaults", dict(DEFAULT_REGISTRY["defaults"]))
    return reg


def save_registry(reg: Dict[str, Any], path: Optional[Path] = None) -> Path:
    p = Path(path) if path else REGISTRY
    _dump_yaml(p, reg)
    return p


# --------------------------------------------------------------------------- #
# 授权目录 + 自动发现
# --------------------------------------------------------------------------- #
def _resolve(path_str: str) -> Path:
    p = Path(str(path_str)).expanduser()
    return p if p.is_absolute() else (ROOT / p)


def authorized_dirs(reg: Optional[Dict[str, Any]] = None) -> List[Path]:
    """允许扫描的模型目录：env BT_MODELS_DIR → models_dir → extra_dirs。"""
    reg = reg or load_registry()
    out: List[Path] = []

    def add(x: str) -> None:
        if not x:
            return
        p = _resolve(x)
        if p not in out:
            out.append(p)

    add(os.environ.get("BT_MODELS_DIR") or "")
    add(str(reg.get("models_dir") or ""))
    for x in reg.get("extra_dirs") or []:
        add(str(x))
    return out


def discover(reg: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """扫描授权目录里的 *.gguf（只 stat，不读内容）。"""
    reg = reg or load_registry()
    scan = reg.get("scan") or {}
    max_depth = max(0, int(scan.get("max_depth", 2)))
    limit = max(1, int(scan.get("limit", 200)))
    defaults = reg.get("defaults") or {}
    found: List[Dict[str, Any]] = []
    seen: Dict[str, int] = {}

    for base in authorized_dirs(reg):
        if not base.is_dir():
            continue
        base_res = base.resolve()
        for root, dirs, files in os.walk(base_res):
            rel_depth = len(Path(root).relative_to(base_res).parts)
            if rel_depth >= max_depth:
                dirs[:] = []
            dirs.sort()
            for fn in sorted(files):
                if not fn.lower().endswith(".gguf"):
                    continue
                p = Path(root) / fn
                try:
                    st = p.stat()
                except OSError:
                    continue
                name = p.stem
                if name in seen:                 # 同名冲突 → 用相对路径消歧
                    rel = p.relative_to(base_res).with_suffix("").as_posix()
                    name = rel.replace("/", "-")
                seen[name] = seen.get(name, 0) + 1
                found.append({
                    "name": name, "gguf": str(p),
                    "ctx": int(defaults.get("ctx", 4096)),
                    "ngl": int(defaults.get("ngl", 99)),
                    "port": int(defaults.get("port", 8080)),
                    "notes": f"自动发现于授权目录：{base}",
                    "source": "auto",
                    "size_gb": round(st.st_size / 1024 ** 3, 2),
                    "exists": True,
                })
                if len(found) >= limit:
                    return found
    return found


def entries(reg: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """合并视图：自动发现 + 显式条目（同名时显式条目覆盖自动条目）。"""
    reg = reg or load_registry()
    out: List[Dict[str, Any]] = []
    for m in reg.get("models") or []:
        e = dict(m)
        e["source"] = "config"
        out.append(e)
    have = {e["name"] for e in out}
    for e in discover(reg):
        if e["name"] not in have:
            out.append(e)
            have.add(e["name"])
    for e in out:
        p = _resolve(str(e.get("gguf") or ""))
        e["path"] = str(p)
        e["exists"] = p.exists()
        if "size_gb" not in e:
            e["size_gb"] = round(p.stat().st_size / 1024 ** 3, 2) if p.exists() else 0.0
        for k, v in (reg.get("defaults") or {}).items():
            e.setdefault(k, v)
        e["active"] = (e.get("name") == reg.get("active"))
    out.sort(key=lambda x: (not x.get("active"), str(x.get("name", ""))))
    return out


def get_entry(name: str, reg: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    for e in entries(reg):
        if e["name"] == name:
            return e
    return None


def active_entry(reg: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    reg = reg or load_registry()
    name = str(reg.get("active") or "")
    if not name:
        es = entries(reg)
        return es[0] if es else None
    return get_entry(name, reg)


def active_gguf(reg: Optional[Dict[str, Any]] = None) -> Optional[Path]:
    e = active_entry(reg)
    if not e:
        return None
    p = Path(str(e.get("path") or e.get("gguf") or ""))
    return p if p.is_absolute() else (ROOT / p)


def use_model(name: str, path: Optional[Path] = None) -> Dict[str, Any]:
    """把 active 切到 name（自动发现的或显式的都行）；未知名字抛 KeyError。"""
    p = Path(path) if path else REGISTRY
    reg = load_registry(p)
    e = get_entry(name, reg)
    if e is None:
        names = [x["name"] for x in entries(reg)]
        raise KeyError(f"未知模型 {name!r}（可选：{', '.join(names) or '（授权目录里没有 .gguf）'}）")
    reg["active"] = name
    save_registry(reg, p)
    return e


def add_model(name: str, gguf: str, *, ctx: int = 4096, ngl: int = 99, port: int = 8080,
              notes: str = "", path: Optional[Path] = None) -> Dict[str, Any]:
    p = Path(path) if path else REGISTRY
    reg = load_registry(p)
    models = [m for m in reg.get("models") or [] if m.get("name") != name]
    models.append({"name": name, "gguf": gguf, "ctx": int(ctx), "ngl": int(ngl),
                   "port": int(port), "notes": notes})
    reg["models"] = models
    if not reg.get("active"):
        reg["active"] = name
    save_registry(reg, p)
    return get_entry(name, reg) or {}


def remove_model(name: str, path: Optional[Path] = None) -> bool:
    p = Path(path) if path else REGISTRY
    reg = load_registry(p)
    before = len(reg.get("models") or [])
    reg["models"] = [m for m in reg.get("models") or [] if m.get("name") != name]
    if len(reg["models"]) == before:
        return False
    if reg.get("active") == name:
        rest = entries(reg)
        reg["active"] = rest[0]["name"] if rest else ""
    save_registry(reg, p)
    return True


# --------------------------------------------------------------------------- #
# 与 llama-server / agent 的对接
# --------------------------------------------------------------------------- #
def _agent_llamacpp_cfg() -> Tuple[Dict[str, Any], str]:
    cfg = _load_yaml(AGENT_CFG)
    return dict(cfg.get("llamacpp") or {}), str(cfg.get("backend") or "")


def server_props(host: str = "127.0.0.1", port: int = 8080, timeout: float = 5.0) -> Dict[str, Any]:
    try:
        with urllib.request.urlopen(f"http://{host}:{port}/props", timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return {}


def _norm(p: str) -> str:
    return os.path.normcase(os.path.normpath(p.replace("/", os.sep)))


def doctor() -> Dict[str, Any]:
    reg = load_registry()
    llm_cfg, backend = _agent_llamacpp_cfg()
    act = active_entry(reg)
    dirs = authorized_dirs(reg)
    out: Dict[str, Any] = {
        "registry": str(REGISTRY),
        "authorized_dirs": [str(d) for d in dirs],
        "dirs_exist": [str(d) for d in dirs if d.is_dir()],
        "discovered": len(discover(reg)),
        "models": len(entries(reg)),
        "active": (act or {}).get("name", ""),
        "active_gguf": (act or {}).get("path", ""),
        "active_exists": bool((act or {}).get("exists")),
        "agent_backend": backend,
        "issues": [],
    }
    if not out["dirs_exist"]:
        out["issues"].append("没有任何授权目录存在（检查 models_dir / extra_dirs）")
    if not out["models"]:
        out["issues"].append("授权目录里没发现可用 .gguf 模型")
    elif not out["active"]:
        out["issues"].append("没有 active 模型")
    elif not out["active_exists"]:
        out["issues"].append(f"active 模型文件不存在：{out['active_gguf']}")
    if backend != "llamacpp":
        out["issues"].append(f"agent/config.yaml 的 backend={backend!r}（不是 llamacpp，"
                             f"不会真的去调 llama-server）")

    host = str(llm_cfg.get("host") or "127.0.0.1")
    port = int(llm_cfg.get("port") or 8080)
    props = server_props(host, port)
    out["server_up"] = bool(props)
    if props:
        sp = str(props.get("model_path") or props.get("model") or "")
        out["server_model"] = sp
        if sp and act and _norm(sp) != _norm(str(act.get("path") or "")):
            out["issues"].append("llama-server 正在跑的是另一个模型（重启："
                                 "python -m agent.models use <name> --apply）")
        out["server_chat_template"] = bool(props.get("chat_template"))
    else:
        out["issues"].append(f"llama-server 没响应（{host}:{port}）")
    return out


def restart_server(entry: Dict[str, Any], *, timeout: float = 300.0) -> Tuple[int, str]:
    gguf = Path(str(entry.get("path") or entry.get("gguf") or ""))
    if not gguf.exists():
        return 2, f"GGUF 不存在：{gguf}"
    logs: List[str] = []
    for argv in ([sys.executable, str(DEPLOY), "stop"],
                 [sys.executable, str(DEPLOY), "serve",
                  "--model", str(gguf), "--ctx", str(int(entry.get("ctx") or 4096)),
                  "--ngl", str(int(entry.get("ngl") or 99)),
                  "--port", str(int(entry.get("port") or 8080))]):
        p = subprocess.run(argv, cwd=str(ROOT), capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
        out = (p.stdout + p.stderr).strip()[-400:]
        logs.append(f"$ {' '.join(argv[2:])} -> exit {p.returncode}\n{out}")
        if p.returncode != 0 and "stop" not in argv:
            return p.returncode, "\n".join(logs)
    return 0, "\n".join(logs)


# --------------------------------------------------------------------------- #
# 自检
# --------------------------------------------------------------------------- #
def selftest() -> Dict[str, Any]:
    import tempfile
    checks: List[Dict[str, Any]] = []

    def chk(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail)})

    td = Path(tempfile.mkdtemp(prefix="bt-models-"))
    mdir = td / "models"
    (mdir / "nested").mkdir(parents=True)
    (mdir / "a-small.gguf").write_bytes(b"GGUF" + b"\x00" * 2048)
    (mdir / "nested" / "b-deep.gguf").write_bytes(b"GGUF" + b"\x00" * 1024)
    (mdir / "notes.txt").write_text("not a model", encoding="utf-8")
    (td / "outside.gguf").write_bytes(b"GGUF")           # 授权目录之外

    regp = td / "models.yaml"
    save_registry({"models_dir": str(mdir), "extra_dirs": [],
                   "scan": {"max_depth": 2, "limit": 50},
                   "defaults": {"ctx": 4096, "ngl": 99, "port": 8080},
                   "active": "", "models": []}, regp)

    chk("注册表不存在 → 内置默认带 models_dir",
        bool(load_registry(td / "nope.yaml").get("models_dir")))
    reg = load_registry(regp)
    names = sorted(d["name"] for d in discover(reg))
    chk("自动发现授权目录下的 .gguf（含子目录）", names == ["a-small", "b-deep"], str(names))
    chk("非 .gguf 不算模型", "notes" not in names)
    chk("授权目录之外的文件不被发现", all("outside" not in n for n in names), str(names))
    chk("授权目录 = models_dir",
        [str(d) for d in authorized_dirs(reg)] == [str(mdir.resolve())],
        str(authorized_dirs(reg)))

    es = entries(reg)
    chk("entries() 含自动发现且 source=auto",
        len(es) == 2 and all(e["source"] == "auto" for e in es), str([e["name"] for e in es]))
    chk("自动条目带 exists / size_gb",
        all(e["exists"] and isinstance(e.get("size_gb"), float) for e in es),
        str([(e["name"], e.get("size_gb")) for e in es]))
    chk("active 为空时 active_entry 取第一个",
        (active_entry(reg) or {}).get("name") in names, str(active_entry(reg)))

    used = use_model("b-deep", regp)
    chk("use 一个自动发现的模型",
        load_registry(regp).get("active") == "b-deep" and used["name"] == "b-deep")
    chk("active_gguf 指向该文件",
        str(active_gguf(load_registry(regp))) == str((mdir / "nested" / "b-deep.gguf").resolve()))

    add_model("a-small", str(mdir / "a-small.gguf"), ctx=8192, ngl=10, port=9001,
              notes="override", path=regp)
    e2 = get_entry("a-small", load_registry(regp)) or {}
    chk("显式条目覆盖同名自动条目（ctx=8192, source=config）",
        e2.get("ctx") == 8192 and e2.get("source") == "config", str(e2))
    chk("覆盖后不重复", len(entries(load_registry(regp))) == 2)

    remove_model("a-small", regp)
    e3 = get_entry("a-small", load_registry(regp)) or {}
    chk("删掉显式条目后回落到自动发现",
        e3.get("source") == "auto" and e3.get("ctx") == 4096, str(e3))

    try:
        use_model("ghost", regp)
        chk("未知模型名应报错", False, "没抛异常")
    except KeyError:
        chk("未知模型名应报错", True)

    deep = mdir / "l1" / "l2" / "l3"
    deep.mkdir(parents=True)
    (deep / "too-deep.gguf").write_bytes(b"GGUF")
    names2 = [d["name"] for d in discover(load_registry(regp))]
    chk("max_depth=2 时不发现更深层 gguf", "too-deep" not in names2, str(names2))

    chk("doctor 不抛异常", isinstance(doctor().get("issues"), list))

    passed = sum(1 for c in checks if c["ok"])
    return {"passed": passed, "failed": len(checks) - passed, "total": len(checks),
            "checks": checks}


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m agent.models",
                                 description="llama.cpp 模型：授权目录自动发现 + 切换")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list")
    sub.add_parser("current")
    sub.add_parser("path")
    sub.add_parser("dir")
    sub.add_parser("doctor")
    sub.add_parser("selftest")

    p = sub.add_parser("use")
    p.add_argument("name")
    p.add_argument("--apply", action="store_true", help="顺便停掉旧 llama-server 并用新模型拉起")

    p = sub.add_parser("add")
    p.add_argument("name")
    p.add_argument("--gguf", required=True)
    p.add_argument("--ctx", type=int, default=None)
    p.add_argument("--ngl", type=int, default=None)
    p.add_argument("--port", type=int, default=None)
    p.add_argument("--notes", default="")

    p = sub.add_parser("remove")
    p.add_argument("name")

    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    reg = load_registry()
    defaults = reg.get("defaults") or {}

    if args.cmd == "selftest":
        r = selftest()
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            for c in r["checks"]:
                print(f"[{'PASS' if c['ok'] else 'FAIL'}] {c['name']}"
                      + (f"  {c['detail']}" if not c["ok"] else ""))
            print(f"{r['passed']}/{r['total']} 通过")
        return 0 if r["failed"] == 0 else 1
    if args.cmd == "dir":
        dirs = authorized_dirs(reg)
        if args.json:
            print(json.dumps({"authorized_dirs": [str(d) for d in dirs],
                              "exists": [d.is_dir() for d in dirs]}, ensure_ascii=False,
                             indent=2))
        else:
            print("授权模型目录（只从这里自动发现）：")
            for d in dirs:
                n = len(list(d.glob("*.gguf"))) if d.is_dir() else 0
                print(f"  [{'OK ' if d.is_dir() else '-- '}] {d}  顶层 gguf={n}")
            print("\n改目录：编辑 agent/models.yaml 的 models_dir / extra_dirs，"
                  "或设环境变量 BT_MODELS_DIR")
        return 0
    if args.cmd == "list":
        es = entries(reg)
        if args.json:
            print(json.dumps(es, ensure_ascii=False, indent=2))
        else:
            if not es:
                print("（授权目录里没有 .gguf 模型；看 python -m agent.models dir）")
                return 0
            print(f"{'name':<34}{'source':<8}{'exists':<8}{'GB':>6}  ctx  ngl  port")
            for e in es:
                print(f"{'★' if e['active'] else ' '} {e['name']:<32}{e['source']:<8}"
                      f"{('yes' if e['exists'] else 'no'):<8}{e['size_gb']:>6.2f}"
                      f"  {e.get('ctx', 0):<4} {e.get('ngl', 0):<4} {e.get('port', 0):<5}")
            print("\n（★ = 当前 active；切换：python -m agent.models use <name> --apply）")
        return 0
    if args.cmd == "current":
        print(json.dumps(active_entry(reg) or {}, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "path":
        g = active_gguf(reg)
        if not g:
            print("没有 active 模型", file=sys.stderr)
            return 1
        print(str(g))
        return 0
    if args.cmd == "doctor":
        d = doctor()
        if args.json:
            print(json.dumps(d, ensure_ascii=False, indent=2))
        else:
            print(f"注册表: {d['registry']}")
            print(f"授权目录: {', '.join(d['dirs_exist']) or '(都不存在)'}")
            print(f"自动发现: {d['discovered']} 个 .gguf；可用模型共 {d['models']} 个")
            print(f"active: {d['active']}  ->  {d['active_gguf']}  exists={d['active_exists']}")
            print(f"agent.backend: {d['agent_backend']}")
            print(f"llama-server: up={d['server_up']} model={(d.get('server_model') or '-')}")
            for it in d["issues"]:
                print(f"  [i] {it}")
            if not d["issues"]:
                print("  OK：授权目录 / GGUF / llama-server 一致")
        return 0 if not d["issues"] else 2
    if args.cmd == "use":
        try:
            e = use_model(args.name)
        except KeyError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print(f"已切换 active = {e['name']}  ({e['path']})")
        if not e["exists"]:
            print("  [!] 该 GGUF 文件不存在，先放好文件", file=sys.stderr)
        if args.apply:
            code, out = restart_server(e)
            print(out)
            print(f"重启 llama-server exit={code}")
            return code or 0
        print("  （要让正在跑的 llama-server 生效：加 --apply 或手动重启）")
        return 0
    if args.cmd == "add":
        e = add_model(args.name, args.gguf,
                      ctx=int(args.ctx if args.ctx is not None else defaults.get("ctx", 4096)),
                      ngl=int(args.ngl if args.ngl is not None else defaults.get("ngl", 99)),
                      port=int(args.port if args.port is not None else defaults.get("port", 8080)),
                      notes=args.notes)
        print(f"已登记 {e['name']} -> {e['path']}  exists={e['exists']}")
        return 0
    if args.cmd == "remove":
        ok = remove_model(args.name)
        print("已删除" if ok else "没找到该模型（显式条目）")
        return 0 if ok else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
