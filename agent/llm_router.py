#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent/llm_router.py — 「线上 API 总控 + 本地模型过滤/检测/初判」分级路由。

架构
----
    Tier-0 规则/传感器（net_sensor、suricata、lowlevel、memscan…）   ← 廉价筛选
        ↓ 只把「可疑」事件交给模型
    Tier-1 本地模型（3B Qwen，本机 GGUF）                            ← 过滤 / 检测 / 初判
        ↓ 只有「攻击 / 不确定 / 需复核」才升级
    Tier-2 线上 API 总控（OpenAI 兼容，企业白名单主机）              ← 复核 + 最终判定
        ↓ 预算 / 熔断 / 4xx 不重试 / 接地校验失败回退本地
    输出最终研判 + 动作 JSON（仍走 R3 + 准入闸门 + PDCERF + R5）

为什么这样能降误报
------------------
* 本地 3B 负责**过滤**：绝大多数良性/低置信事件在本地就被判成良性，不消耗线上配额；
* 线上大模型只处理「本地拿不准或要确认的攻击」，提供第二意见并纠正本地误判；
* 线上下线/超预算时**自动回退本地**（不是报错），并记录降级原因；
* 分级结果写审计 `logs/online_api_audit.jsonl`（不含任何密钥）。

安全约束
--------
* 线上 API 基址必须在 `security/policy.yaml: online_api.allowed_hosts` 白名单内且 https；
* API key 只从环境变量读（R4），缺失即视为不可用（fail-closed）；
* 出网文本先脱敏（凭据/邮箱必脱敏；IP 是否脱敏由 `redaction.mask_ip` 控制——
  动作参数需要真实 IP，默认保留 IP，但仍可开关）；
* 有预算（每分钟/每日）、熔断（连续失败后冷却），不会把配额烧穿。

自检：python -m agent.llm_router --selftest
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from security.enterprise_policy import check_online_api, load_policy  # noqa: E402
from security.sanitize import get_logger, mask_text  # noqa: E402

LOG = get_logger("agent.llm_router")

__all__ = [
    "OnlineAPIConfig", "OpenAICompatibleBackend", "OnlineRouter", "OnlineResult",
    "build_router", "run_selftest",
]


# --------------------------------------------------------------------------- #
#  配置
# --------------------------------------------------------------------------- #

@dataclass
class OnlineAPIConfig:
    enabled: bool = False
    base_url: str = "https://api.deepseek.com/v1"
    model: str = "deepseek-chat"
    api_key_env: str = "ONLINE_API_KEY"
    timeout: float = 60.0
    max_tokens: int = 700
    temperature: float = 0.1
    max_per_minute: int = 6
    max_per_day: int = 300
    failure_threshold: int = 3
    cooldown_seconds: int = 300
    telemetry_chars: int = 1200
    mask_ip: bool = False                      # 动作参数需要真实 IP；凭据/邮箱始终脱敏
    escalate_verdicts: Tuple[str, ...] = ("attack", "unclear", "suspicious")
    escalate_on_review: bool = True
    escalate_on_ungrounded: bool = True
    audit_path: str = "logs/online_api_audit.jsonl"

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "OnlineAPIConfig":
        raw = raw or {}
        red = raw.get("redaction") or {}
        verdicts = raw.get("escalate_verdicts") or ["attack", "unclear", "suspicious"]
        return cls(
            enabled=bool(raw.get("enabled", False)),
            base_url=str(raw.get("base_url") or "https://api.deepseek.com/v1"),
            model=str(raw.get("model") or "deepseek-chat"),
            api_key_env=str(raw.get("api_key_env") or "ONLINE_API_KEY"),
            timeout=float(raw.get("timeout", 60.0)),
            max_tokens=int(raw.get("max_tokens", 700)),
            temperature=float(raw.get("temperature", 0.1)),
            max_per_minute=int(raw.get("max_per_minute", 6)),
            max_per_day=int(raw.get("max_per_day", 300)),
            failure_threshold=int(raw.get("failure_threshold", 3)),
            cooldown_seconds=int(raw.get("cooldown_seconds", 300)),
            telemetry_chars=int(raw.get("telemetry_chars", 1200)),
            mask_ip=bool(red.get("mask_ip", False)),
            escalate_verdicts=tuple(str(v) for v in verdicts),
            escalate_on_review=bool(raw.get("escalate_on_review", True)),
            escalate_on_ungrounded=bool(raw.get("escalate_on_ungrounded", True)),
            audit_path=str(raw.get("audit_path", "logs/online_api_audit.jsonl")),
        )


# --------------------------------------------------------------------------- #
#  OpenAI 兼容后端
# --------------------------------------------------------------------------- #

class OpenAICompatibleBackend:
    """最小 OpenAI /chat/completions 客户端（纯标准库）。"""

    name = "online"

    def __init__(self, cfg: OnlineAPIConfig, policy: Optional[Dict[str, Any]] = None) -> None:
        self.cfg = cfg
        self.policy = policy if policy is not None else load_policy()
        self.policy_error = check_online_api(cfg.base_url, self.policy)

    def api_key(self) -> str:
        return os.environ.get(self.cfg.api_key_env, "")

    def available(self) -> Tuple[bool, str]:
        if not self.cfg.enabled:
            return False, "online_api.enabled=false"
        if self.policy_error:
            return False, f"企业白名单拒绝: {self.policy_error}"
        if not self.api_key():
            return False, f"缺少环境变量 {self.cfg.api_key_env}"
        return True, f"{self.cfg.base_url} model={self.cfg.model}"

    def generate(self, system: str, user: str, max_new_tokens: Optional[int] = None) -> str:
        ok, why = self.available()
        if not ok:
            raise RuntimeError(why)
        url = self.cfg.base_url.rstrip("/") + "/chat/completions"
        payload = {
            "model": self.cfg.model,
            "temperature": self.cfg.temperature,
            "max_tokens": int(max_new_tokens or self.cfg.max_tokens),
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            url, data=body, method="POST",
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {self.api_key()}"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.cfg.timeout) as resp:  # noqa: S310
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")[:300]
            except Exception:  # noqa: BLE001
                pass
            raise RuntimeError(f"在线 API HTTP {exc.code}: {mask_text(detail)}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RuntimeError(f"在线 API 请求失败: {type(exc).__name__}: {exc}") from exc
        try:
            data = json.loads(raw)
            content = ((data.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
        except (json.JSONDecodeError, AttributeError, IndexError) as exc:
            raise RuntimeError(f"在线 API 响应无法解析: {exc}") from exc
        if not content.strip():
            raise RuntimeError("在线 API 返回空内容")
        return str(content)


# --------------------------------------------------------------------------- #
#  路由 / 预算 / 熔断
# --------------------------------------------------------------------------- #

@dataclass
class OnlineResult:
    ok: bool = False
    answer: str = ""
    error: str = ""
    model: str = ""
    elapsed_ms: int = 0
    escalated: bool = False
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


MASTER_SYSTEM_PROMPT = """你是蓝队应急响应的**线上总控**。本地小模型已完成过滤、检测与初判，你负责复核并给出最终判定与处置建议。

【硬性要求】
1. 只依据下面提供的「本案观测」「本地初判」「遥测片段」判断；不得编造 IP、域名、文件哈希、CVE、ATT&CK 编号或路径。缺信息就写「未获取到该项信息」。
2. 结论必须收口：写「判定为攻击」/「判定为正常业务」/「无法确定（并说明缺哪项证据）」之一。不要只写「疑似」。
3. 证据与推理：先列可核验的具体事实（数值、时间、端口、进程），再给结论；若认为本地初判是误报，必须明确写出「纠正：…」和理由（如业务归属证据、良性基线）。
4. 建议动作必须是白名单内的动作 JSON，每行一个，放在 ```action 代码块内，形如
   {"action": "query_logs", "args": {"host_id": "web-01", "query": "..."}}
   不可逆动作（隔离/封禁/删除等）必须说明理由；没有把握时不要给不可逆动作。
5. 输出结构：一、研判结论  二、证据与推理  三、建议动作。"""


class OnlineRouter:
    """本地 → 线上的分级路由（预算 + 熔断 + 审计）。"""

    def __init__(self, cfg: OnlineAPIConfig, *,
                 backend: Optional[OpenAICompatibleBackend] = None,
                 policy: Optional[Dict[str, Any]] = None,
                 audit_path: Optional[Path] = None,
                 clock=time.time) -> None:
        self.cfg = cfg
        self.policy = policy if policy is not None else load_policy()
        self.backend = backend or OpenAICompatibleBackend(cfg, self.policy)
        self.audit_path = Path(audit_path) if audit_path else (PROJECT_ROOT / cfg.audit_path)
        self.clock = clock
        self._minute: Deque[float] = deque()
        self._day: str = date.today().isoformat()
        self._day_count = 0
        self._fail_streak = 0
        self._open_until = 0.0

    # -- 熔断 -- #
    def circuit_open(self) -> bool:
        return self.clock() < self._open_until

    def _trip(self) -> None:
        self._fail_streak += 1
        if self._fail_streak >= max(1, self.cfg.failure_threshold):
            self._open_until = self.clock() + self.cfg.cooldown_seconds
            LOG.warning("线上 API 连续失败 %d 次，熔断 %d 秒", self._fail_streak,
                        self.cfg.cooldown_seconds)

    def _budget_left(self) -> Tuple[bool, str]:
        now = self.clock()
        while self._minute and now - self._minute[0] > 60.0:
            self._minute.popleft()
        today = date.today().isoformat()
        if today != self._day:
            self._day = today
            self._day_count = 0
        if len(self._minute) >= self.cfg.max_per_minute:
            return False, f"超过每分钟预算 {self.cfg.max_per_minute}"
        if self._day_count >= self.cfg.max_per_day:
            return False, f"超过每日预算 {self.cfg.max_per_day}"
        return True, ""

    def _record_call(self) -> None:
        self._minute.append(self.clock())
        self._day_count += 1

    # -- 判定是否升级 -- #
    def should_escalate(self, verdict: str, *, needs_review: bool = False,
                        grounded_ok: bool = True, attack_strict: bool = False,
                        hedged: bool = False, contradictory: bool = False
                        ) -> Tuple[bool, str]:
        v = str(verdict or "unclear").lower()
        if not self.cfg.enabled:
            return False, "online_api 未启用"
        ok, why = self.backend.available()
        if not ok:
            return False, why
        if self.circuit_open():
            return False, "熔断中"
        if v in self.cfg.escalate_verdicts:
            return True, f"本地判定 {v}"
        if self.cfg.escalate_on_review and needs_review:
            return True, "本地标记需复核"
        if self.cfg.escalate_on_ungrounded and not grounded_ok:
            return True, "本地回答接地失败"
        if hedged or contradictory or (v == "attack" and not attack_strict):
            return True, "本地结论存在模糊/矛盾"
        return False, f"本地判定为 {v}（无需升级）"

    # -- 调用 -- #
    def ask(self, alert: str, local_answer: str, local_verdict: str,
            telemetry: str = "", *, case_id: str = "") -> OnlineResult:
        t0 = time.time()
        res = OnlineResult(model=self.cfg.model)
        if not self.cfg.enabled:
            res.error = "online_api 未启用"
            return res
        ok, why = self.backend.available()
        if not ok:
            res.error = why
            return res
        if self.circuit_open():
            res.error = "线上 API 熔断冷却中"
            return res
        okb, whyb = self._budget_left()
        if not okb:
            res.error = whyb
            return res

        red = _redact(alert, mask_ip=self.cfg.mask_ip)
        red_telemetry = _redact(telemetry or "", mask_ip=self.cfg.mask_ip)[: self.cfg.telemetry_chars]
        red_local = _redact(local_answer or "", mask_ip=self.cfg.mask_ip)[: 2000]
        user = "\n".join([
            "【本案观测（脱敏）】", red or "（空）", "",
            f"【本地初判】verdict={local_verdict}", "",
            "【本地回答（节选）】", red_local or "（空）", "",
            "【遥测片段（脱敏）】", red_telemetry or "（无）", "",
            "请复核并给出最终结论（结构与要求见系统提示）。",
        ])
        res.escalated = True
        self._record_call()
        try:
            answer = self.backend.generate(MASTER_SYSTEM_PROMPT, user)
            res.ok = True
            res.answer = answer
            self._fail_streak = 0
        except Exception as exc:  # noqa: BLE001 — 线上失败必须回退本地，不抛出
            res.ok = False
            res.error = str(exc)
            self._trip()
        res.elapsed_ms = int((time.time() - t0) * 1000)
        self._audit(case_id=case_id, verdict=local_verdict, ok=res.ok,
                    sent_chars=len(user), error=res.error, elapsed_ms=res.elapsed_ms)
        return res

    def _audit(self, *, case_id: str, verdict: str, ok: bool, sent_chars: int,
               error: str, elapsed_ms: int) -> None:
        try:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            rec = {
                "ts": time.time(), "case_id": case_id, "model": self.cfg.model,
                "host": (urllib.parse.urlparse(self.cfg.base_url).hostname or ""),
                "local_verdict": verdict, "ok": ok, "sent_chars": sent_chars,
                "elapsed_ms": elapsed_ms, "error": mask_text(error)[:300],
            }
            with self.audit_path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError:
            pass


def _redact(text: str, *, mask_ip: bool) -> str:
    return mask_text(text or "", mask_ip=mask_ip)


def build_router(cfg: Dict[str, Any], policy: Optional[Dict[str, Any]] = None
                 ) -> Optional[OnlineRouter]:
    raw = cfg or {}
    if not bool(raw.get("enabled", False)):
        return None
    ocfg = OnlineAPIConfig.from_dict(raw)
    return OnlineRouter(ocfg, policy=policy if policy is not None else load_policy())


# --------------------------------------------------------------------------- #
#  自检（本地假 OpenAI 服务，不触网）
# --------------------------------------------------------------------------- #

def run_selftest() -> List[Tuple[str, bool, str]]:
    import tempfile
    import threading
    import urllib.parse as up
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    out: List[Tuple[str, bool, str]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        out.append((name, bool(ok), detail))

    state = {"status": 200, "calls": 0, "last_body": {}}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            state["calls"] += 1
            state["last_body"] = body
            if state["status"] != 200:
                self.send_response(state["status"])
                self.end_headers()
                self.wfile.write(b'{"error":"boom"}')
                return
            content = "一、研判结论\n判定为攻击。\n二、证据与推理\n见遥测。\n三、建议动作\n```action\n{\"action\": \"query_logs\", \"args\": {\"host_id\": \"web-01\", \"query\": \"x\"}}\n```"
            resp = json.dumps({"choices": [{"message": {"content": content}}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}/v1"

    # 1) 白名单策略：本地端口不在 allowed_hosts → 拒绝
    pol_deny = {"online_api": {"enforce": True, "allowed_hosts": ["api.deepseek.com"],
                               "require_https": True}}
    cfg = OnlineAPIConfig(enabled=True, base_url=base, model="test-model",
                          api_key_env="BT_TEST_ONLINE_KEY", max_per_minute=2,
                          max_per_day=10, failure_threshold=2, cooldown_seconds=60)
    os.environ["BT_TEST_ONLINE_KEY"] = "test-key-xyz"
    try:
        r_deny = OnlineRouter(cfg, policy=pol_deny,
                              audit_path=Path(tempfile.mkdtemp()) / "a.jsonl")
        res = r_deny.ask("告警", "本地回答", "attack")
        add("policy: 非白名单主机被拒（不发请求）",
            (not res.ok) and "白名单" in res.error and state["calls"] == 0, res.error)

        # 2) 白名单放行（本地测试策略：允许 127.0.0.1）
        pol_ok = {"online_api": {"enforce": True, "allowed_hosts": ["127.0.0.1"],
                                 "require_https": False}}
        tmp = tempfile.mkdtemp()
        router = OnlineRouter(cfg, policy=pol_ok, audit_path=Path(tmp) / "audit.jsonl")

        # should_escalate 语义
        esc_benign, why_b = router.should_escalate("benign")
        esc_attack, _ = router.should_escalate("attack", attack_strict=True)
        esc_unclear, _ = router.should_escalate("unclear")
        esc_review, _ = router.should_escalate("benign", needs_review=True)
        add("route: 本地良性不升级", esc_benign is False, why_b)
        add("route: 攻击/不确定/需复核 → 升级",
            esc_attack and esc_unclear and esc_review)

        # 3) 成功调用
        res = router.ask("EDR 告警：主机 web-01 与 203.0.113.9 连接，密码=SuperSecret123",
                         "本地初判：攻击", "attack", telemetry="telemetry 片段 password=abc123")
        add("online: 正常返回答案", res.ok and "判定为攻击" in res.answer, res.error)
        sent = json.dumps(state["last_body"], ensure_ascii=False)
        add("online: 出网文本已脱敏（密码不出现）",
            "SuperSecret123" not in sent and "abc123" not in sent)
        add("online: 保留 IP（mask_ip=false）", "203.0.113.9" in sent)
        add("online: 审计落盘", (Path(tmp) / "audit.jsonl").exists())

        # 4) 分钟预算（用全新 router，避免前面成功调用占用配额）
        state["calls"] = 0
        router_b = OnlineRouter(cfg, policy=pol_ok, audit_path=Path(tmp) / "audit_b.jsonl")
        r1 = router_b.ask("a", "b", "attack")
        r2 = router_b.ask("a", "b", "attack")
        r3 = router_b.ask("a", "b", "attack")
        add("online: 每分钟预算生效", r1.ok and r2.ok and (not r3.ok) and "预算" in r3.error,
            r3.error)

        # 5) 熔断（连续失败）
        state["status"] = 500
        router2 = OnlineRouter(cfg, policy=pol_ok, audit_path=Path(tmp) / "audit2.jsonl")
        e1 = router2.ask("a", "b", "attack")
        e2 = router2.ask("a", "b", "attack")
        calls_before = state["calls"]
        e3 = router2.ask("a", "b", "attack")
        add("online: 连续失败熔断（不再打线上）",
            (not e1.ok) and (not e2.ok) and (not e3.ok) and "熔断" in e3.error
            and state["calls"] == calls_before, e3.error)
        state["status"] = 200

        # 6) 缺 key → fail-closed
        os.environ.pop("BT_TEST_ONLINE_KEY", None)
        r_nokey = OnlineRouter(cfg, policy=pol_ok, audit_path=Path(tmp) / "audit3.jsonl")
        res_nk = r_nokey.ask("a", "b", "attack")
        add("online: 缺 API key fail-closed",
            (not res_nk.ok) and "缺少环境变量" in res_nk.error, res_nk.error)
    finally:
        os.environ.pop("BT_TEST_ONLINE_KEY", None)
        srv.shutdown()
        srv.server_close()

    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="线上 API 分级路由")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest or True:
        checks = run_selftest()
        for name, ok, detail in checks:
            print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))
        failed = sum(1 for _, ok, _ in checks if not ok)
        print(f"\n通过 {len(checks) - failed} / 失败 {failed} / 共 {len(checks)}")
        return 0 if failed == 0 else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
