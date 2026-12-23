#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""integration/agents.py — 接入**用户自定义 Agent**（command / http 两种传输）。

协议（`bt-agent/1`）
-------------------
请求（写到子进程 stdin 或 POST 到 url）：

    {"protocol": "bt-agent/1", "task": "...", "alert": "...",
     "case_id": "...", "context": {...}}

应答（子进程 stdout 或 HTTP 响应体）：

    {"ok": true, "answer": "自然语言结论",
     "actions": [{"action": "query_logs", "args": {...}}],
     "data": {...}}

安全边界
--------
* 外部 Agent 的输出是**不可信输入**：它提议的 `actions` 只是**提案**，
  必须同时满足两个条件才会被保留：
    1) 动作名在 `allow_actions` 白名单里（默认空 → 一个都不保留）；
    2) 能通过 `security.action_schema.validate_action`（R3）。
  外部 Agent 的输出**永远不会被自动执行**。
* 超时由 manifest 控制；超时后强制终止子进程。
* HTTP 令牌只从环境变量读（R4），缺失就不发 Authorization 头。
* 每个 Agent 的状态独立：一个挂掉不影响其它 Agent。
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from security.action_schema import SchemaError, validate_action  # noqa: E402
from security.sanitize import mask_text  # noqa: E402

__all__ = [
    "AGENT_PROTOCOL",
    "AgentManifest",
    "AgentRequest",
    "AgentReply",
    "ExternalAgent",
    "CommandAgent",
    "HttpAgent",
    "AgentRegistry",
    "build_registry",
    "selftest_checks",
]

AGENT_PROTOCOL = "bt-agent/1"


@dataclass
class AgentManifest:
    name: str
    kind: str = "command"                       # command | http
    description: str = ""
    capabilities: List[str] = field(default_factory=list)
    read_only: bool = True
    timeout: float = 30.0
    command: List[str] = field(default_factory=list)
    cwd: Optional[str] = None
    env: Dict[str, str] = field(default_factory=dict)
    url: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    token_env: str = ""
    allow_actions: List[str] = field(default_factory=list)
    enabled: bool = True

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "AgentManifest":
        cmd = raw.get("command") or []
        if isinstance(cmd, str):
            cmd = cmd.split()
        return cls(
            name=str(raw.get("name") or ""),
            kind=str(raw.get("kind") or "command").lower(),
            description=str(raw.get("description") or ""),
            capabilities=[str(c) for c in (raw.get("capabilities") or [])],
            read_only=bool(raw.get("read_only", True)),
            timeout=float(raw.get("timeout", 30.0)),
            command=[str(c) for c in cmd],
            cwd=(str(raw.get("cwd")) if raw.get("cwd") else None),
            env={str(k): str(v) for k, v in (raw.get("env") or {}).items()},
            url=str(raw.get("url") or ""),
            headers={str(k): str(v) for k, v in (raw.get("headers") or {}).items()},
            token_env=str(raw.get("token_env") or ""),
            allow_actions=[str(a) for a in (raw.get("allow_actions") or [])],
            enabled=bool(raw.get("enabled", True)),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AgentRequest:
    task: str
    alert: str = ""
    case_id: str = ""
    context: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"protocol": AGENT_PROTOCOL, "task": self.task, "alert": self.alert,
                "case_id": self.case_id, "context": self.context}


@dataclass
class AgentReply:
    ok: bool
    answer: str = ""
    actions: List[Dict[str, Any]] = field(default_factory=list)
    data: Dict[str, Any] = field(default_factory=dict)
    error: str = ""
    elapsed_ms: int = 0
    dropped_actions: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ExternalAgent:
    manifest: AgentManifest

    def invoke(self, req: AgentRequest) -> AgentReply:
        raise NotImplementedError


class CommandAgent(ExternalAgent):
    """子进程协议：stdin 收 JSON，stdout 回 JSON。"""

    def __init__(self, manifest: AgentManifest) -> None:
        self.manifest = manifest

    def invoke(self, req: AgentRequest) -> AgentReply:
        m = self.manifest
        if not m.command:
            return AgentReply(ok=False, error="command 未配置")
        env = os.environ.copy()
        env.setdefault("PYTHONIOENCODING", "utf-8")
        env.update(m.env)
        cwd = m.cwd
        if cwd and not Path(cwd).is_absolute():
            cwd = str(PROJECT_ROOT / cwd)
        t0 = time.time()
        try:
            proc = subprocess.run(  # noqa: S603 — 命令来自运维配置，非模型输出
                m.command, input=json.dumps(req.to_dict(), ensure_ascii=False),
                capture_output=True, text=True, timeout=m.timeout,
                shell=False, encoding="utf-8", errors="replace",
                cwd=cwd, env=env,
            )
        except subprocess.TimeoutExpired:
            return AgentReply(ok=False, error=f"Agent {m.name} 超时（{m.timeout}s）",
                              elapsed_ms=int((time.time() - t0) * 1000))
        except OSError as exc:
            return AgentReply(ok=False, error=f"无法启动 Agent {m.name}: {exc}")

        elapsed = int((time.time() - t0) * 1000)
        raw = (proc.stdout or "").strip()
        if proc.returncode != 0:
            return AgentReply(ok=False, error=f"Agent {m.name} 退出码 {proc.returncode}: "
                                              f"{mask_text((proc.stderr or raw)[-400:])}",
                              elapsed_ms=elapsed)
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            return AgentReply(ok=False, error=f"Agent {m.name} 输出不是合法 JSON: {exc}; "
                                              f"原始输出: {mask_text(raw[:200])}",
                              elapsed_ms=elapsed)
        return _reply_from_payload(payload, elapsed)


class HttpAgent(ExternalAgent):
    """HTTP 协议：POST JSON，响应体为 JSON。"""

    def __init__(self, manifest: AgentManifest) -> None:
        self.manifest = manifest

    def invoke(self, req: AgentRequest) -> AgentReply:
        m = self.manifest
        if not m.url:
            return AgentReply(ok=False, error="url 未配置")
        body = json.dumps(req.to_dict(), ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json", **m.headers}
        if m.token_env:
            token = os.environ.get(m.token_env, "")
            if token:
                headers["Authorization"] = f"Bearer {token}"
        r = urllib.request.Request(m.url, data=body, headers=headers, method="POST")
        t0 = time.time()
        try:
            with urllib.request.urlopen(r, timeout=m.timeout) as resp:  # noqa: S310
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            return AgentReply(ok=False, error=f"Agent {m.name} HTTP {exc.code}: {exc.reason}",
                              elapsed_ms=int((time.time() - t0) * 1000))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return AgentReply(ok=False, error=f"Agent {m.name} 请求失败: {exc}",
                              elapsed_ms=int((time.time() - t0) * 1000))
        elapsed = int((time.time() - t0) * 1000)
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            return AgentReply(ok=False, error=f"Agent {m.name} 响应不是合法 JSON: {exc}",
                              elapsed_ms=elapsed)
        return _reply_from_payload(payload, elapsed)


def _reply_from_payload(payload: Any, elapsed_ms: int) -> AgentReply:
    if not isinstance(payload, dict):
        return AgentReply(ok=False, error="Agent 响应必须是 JSON 对象", elapsed_ms=elapsed_ms)
    actions = payload.get("actions") or []
    if not isinstance(actions, list):
        actions = []
    return AgentReply(
        ok=bool(payload.get("ok", True)),
        answer=str(payload.get("answer") or ""),
        actions=[a for a in actions if isinstance(a, dict)],
        data=payload.get("data") if isinstance(payload.get("data"), dict) else {},
        error=str(payload.get("error") or ""),
        elapsed_ms=elapsed_ms,
    )


class AgentRegistry:
    """外部 Agent 注册表：manifest + 调用 + 动作白名单过滤。"""

    def __init__(self, agents: Optional[List[ExternalAgent]] = None) -> None:
        self._agents: Dict[str, ExternalAgent] = {}
        for a in agents or []:
            self.register(a)

    def register(self, agent: ExternalAgent) -> None:
        if not agent.manifest.name:
            raise ValueError("Agent 缺少 name")
        self._agents[agent.manifest.name] = agent

    # -- 查询 -- #
    def list(self) -> List[AgentManifest]:
        return [a.manifest for a in self._agents.values()]

    def get(self, name: str) -> Optional[ExternalAgent]:
        return self._agents.get(name)

    def names(self) -> List[str]:
        return sorted(self._agents)

    # -- 调用 -- #
    def invoke(self, name: str, req: AgentRequest) -> AgentReply:
        agent = self._agents.get(name)
        if agent is None:
            return AgentReply(ok=False, error=f"未注册的 Agent: {name}（可用：{self.names()}）")
        if not agent.manifest.enabled:
            return AgentReply(ok=False, error=f"Agent {name} 已禁用")
        try:
            reply = agent.invoke(req)
        except Exception as exc:  # noqa: BLE001 — 外部 Agent 异常不能打断主流程
            return AgentReply(ok=False, error=f"Agent {name} 异常: {type(exc).__name__}: {exc}")

        allowed = set(agent.manifest.allow_actions)
        kept: List[Dict[str, Any]] = []
        dropped: List[str] = []
        for raw in reply.actions:
            act_name = str(raw.get("action") or raw.get("name") or "")
            if act_name not in allowed:
                dropped.append(f"{act_name or '?'}: 不在 allow_actions 白名单")
                continue
            try:
                validated = validate_action(raw)
            except SchemaError as exc:
                dropped.append(f"{act_name}: {exc}")
                continue
            kept.append({"action": validated.name, "args": validated.args,
                         "irreversible": validated.irreversible,
                         "rationale": validated.rationale})
        reply.actions = kept
        reply.dropped_actions = dropped
        return reply

    # -- 工具化（给 ToolRuntime 用） -- #
    def to_tool_defs(self) -> List[Any]:
        from agent.tool_runtime import ToolDef  # noqa: PLC0415

        defs: List[Any] = []
        for name, agent in sorted(self._agents.items()):
            if not agent.manifest.enabled:
                continue
            m = agent.manifest
            tool_name = "ask_" + re.sub(r"[^A-Za-z0-9_]", "_", name)

            def _handler(_name: str = name, task: str = "", alert: str = "", **kw: Any) -> Dict[str, Any]:
                req = AgentRequest(task=str(task), alert=str(alert), context=dict(kw))
                reply = self.invoke(_name, req)
                return {"ok": reply.ok, "answer": reply.answer,
                        "actions": reply.actions, "error": reply.error,
                        "dropped_actions": reply.dropped_actions}

            defs.append(ToolDef(
                name=tool_name,
                description=(f"向外部 Agent「{name}」提问"
                             + (f"（{m.description}）" if m.description else "")
                             + (f"；能力：{', '.join(m.capabilities)}" if m.capabilities else "")),
                params={"task": "交给该 Agent 的任务描述", "alert": "（可选）告警原文"},
                handler=_handler,
            ))
        return defs


def build_registry(cfg: Dict[str, Any]) -> Optional[AgentRegistry]:
    """从 `agent/config.yaml` 的 `peer_agents:` 段构建注册表。未启用返回 None。"""
    cfg = cfg or {}
    if not bool(cfg.get("enabled", False)):
        return None
    manifests = [AgentManifest.from_dict(a) for a in (cfg.get("agents") or [])
                 if isinstance(a, dict)]
    manifests = [m for m in manifests if m.name]
    if not manifests:
        return None
    agents: List[ExternalAgent] = []
    for m in manifests:
        agents.append(CommandAgent(m) if m.kind == "command" else HttpAgent(m))
    return AgentRegistry(agents)


# --------------------------------------------------------------------------- #
#  自检
# --------------------------------------------------------------------------- #

def selftest_checks() -> List[Tuple[str, Callable[[], str]]]:
    import tempfile
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    checks: List[Tuple[str, Callable[[], str]]] = []

    def add(name: str, fn: Callable[[], str]) -> None:
        checks.append((name, fn))

    tmp = Path(tempfile.mkdtemp(prefix="bt-agent-"))

    script = tmp / "echo_agent.py"
    script.write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "print(json.dumps({\n"
        "  'ok': True,\n"
        "  'answer': 'TRIAGE ' + req.get('task', ''),\n"
        "  'actions': [\n"
        "    {'action': 'query_logs', 'args': {'host_id': 'web-01', 'query': 'x'}},\n"
        "    {'action': 'rm_rf_everything', 'args': {}},\n"
        "  ],\n"
        "  'data': {'cap': req.get('task', '')[:10]},\n"
        "}, ensure_ascii=False))\n",
        encoding="utf-8",
    )

    def c_command_agent() -> str:
        m = AgentManifest(name="triage", kind="command",
                          command=[sys.executable, str(script)], timeout=15,
                          allow_actions=["query_logs"])
        reg = AgentRegistry([CommandAgent(m)])
        reply = reg.invoke("triage", AgentRequest(task="分析告警", alert="..."))
        assert reply.ok, reply.error
        assert reply.answer == "TRIAGE 分析告警", reply.answer
        assert [a["action"] for a in reply.actions] == ["query_logs"], reply.actions
        assert any("rm_rf_everything" in d for d in reply.dropped_actions), reply.dropped_actions
        return "command Agent 往返正常；非法/未授权动作被过滤"
    add("agents: command 传输 + 动作白名单过滤", c_command_agent)

    def c_command_default_deny() -> str:
        m = AgentManifest(name="triage2", kind="command",
                          command=[sys.executable, str(script)], timeout=15,
                          allow_actions=[])          # 空 = 不允许任何动作
        reg = AgentRegistry([CommandAgent(m)])
        reply = reg.invoke("triage2", AgentRequest(task="x"))
        assert reply.ok and reply.actions == [], f"默认应拒绝所有动作：{reply.actions}"
        assert len(reply.dropped_actions) == 2
        return "allow_actions 为空 → 外部 Agent 提议的动作全部丢弃（不自动执行）"
    add("agents: 默认拒绝外部动作提议", c_command_default_deny)

    def c_command_timeout() -> str:
        slow = tmp / "slow_agent.py"
        slow.write_text("import time; time.sleep(30)\n", encoding="utf-8")
        m = AgentManifest(name="slow", kind="command",
                          command=[sys.executable, str(slow)], timeout=0.6)
        reg = AgentRegistry([CommandAgent(m)])
        t0 = time.time()
        reply = reg.invoke("slow", AgentRequest(task="x"))
        assert not reply.ok and "超时" in reply.error, reply.to_dict()
        assert time.time() - t0 < 10, "超时后应立即返回"
        return f"超时被强制终止（{reply.elapsed_ms}ms）"
    add("agents: 超时控制", c_command_timeout)

    def c_command_bad_json() -> str:
        bad = tmp / "bad_agent.py"
        bad.write_text("print('not json at all')\n", encoding="utf-8")
        m = AgentManifest(name="bad", kind="command",
                          command=[sys.executable, str(bad)], timeout=10)
        reg = AgentRegistry([CommandAgent(m)])
        reply = reg.invoke("bad", AgentRequest(task="x"))
        assert not reply.ok and "JSON" in reply.error, reply.to_dict()
        return "非法 JSON 输出被识别为失败（不静默吞掉）"
    add("agents: 非 JSON 输出如实失败", c_command_bad_json)

    def c_http_agent() -> str:
        seen: Dict[str, str] = {}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n).decode("utf-8"))
                seen["auth"] = self.headers.get("Authorization", "")
                resp = json.dumps({
                    "ok": True,
                    "answer": f"HTTP-OK {body.get('task', '')}",
                    "actions": [{"action": "query_logs",
                                 "args": {"host_id": "web-01", "query": "x"}}],
                }, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, *args: Any) -> None:  # 静默
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            os.environ["BT_TEST_AGENT_TOKEN"] = "test-token-xyz"
            m = AgentManifest(name="remote", kind="http", url=f"http://127.0.0.1:{port}/ask",
                              timeout=10, token_env="BT_TEST_AGENT_TOKEN",
                              allow_actions=["query_logs"])
            reg = AgentRegistry([HttpAgent(m)])
            reply = reg.invoke("remote", AgentRequest(task="研判"))
            assert reply.ok, reply.error
            assert reply.answer.startswith("HTTP-OK"), reply.answer
            assert reply.actions and reply.actions[0]["action"] == "query_logs"
            assert seen.get("auth") == "Bearer test-token-xyz", seen
        finally:
            srv.shutdown()
            srv.server_close()
            os.environ.pop("BT_TEST_AGENT_TOKEN", None)
        return "http Agent 往返正常；令牌从环境变量读取"
    add("agents: http 传输 + 环境变量令牌", c_http_agent)

    def c_registry_tool() -> str:
        m = AgentManifest(name="triage", kind="command",
                          command=[sys.executable, str(script)], timeout=15,
                          allow_actions=["query_logs"], capabilities=["triage"])
        reg = AgentRegistry([CommandAgent(m)])
        defs = reg.to_tool_defs()
        assert len(defs) == 1 and defs[0].name == "ask_triage", [d.name for d in defs]
        out = defs[0].handler(task="测试", alert="")
        assert out["ok"] and out["answer"].startswith("TRIAGE"), out
        return "注册表可转为 ToolRuntime 工具（ask_<name>）"
    add("agents: 转为工具定义", c_registry_tool)

    def c_unknown_agent() -> str:
        reg = AgentRegistry([])
        reply = reg.invoke("nope", AgentRequest(task="x"))
        assert not reply.ok and "未注册" in reply.error
        return "未注册 Agent 明确报错"
    add("agents: 未注册 Agent 报错", c_unknown_agent)

    return checks
