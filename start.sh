#!/usr/bin/env bash
# =============================================================================
#  start.sh — blue-team-agent 一键启动（Linux / Debian·Ubuntu x86_64）
#
#  与 start.bat 对等的交互式菜单；也支持非交互式动作名/编号：
#    ./start.sh                    # 交互菜单
#    ./start.sh 1                  # 环境自检 + 全量模块自检（selftest）
#    ./start.sh 2                  # IDS 实时抓包 + 自动封禁（guard）
#    ./start.sh 3                  # 连接监控 net_sensor 循环（monitor）
#    ./start.sh 4                  # P2P 多主机节点（p2p）
#    ./start.sh 5                  # Agent 研判一条告警（agent）
#    ./start.sh 6                  # 只读 GUI 控制台（gui）
#    ./start.sh 7                  # 防火墙封禁状态（fw）
#    ./start.sh 8 <文件|目录|URL>   # 社工投递面检查（soceng）
#    ./start.sh 9                  # 本地模型服务 llama.cpp（llm）
#    ./start.sh M                  # llama.cpp 模型注册表 list/use/doctor
#    ./start.sh D                  # 一键部署：依赖→工具发现→后台启动全模块
#    ./start.sh B / L              # 后台守护：普通 / 轻量配置
#    ./start.sh S / X              # 后台守护：状态 / 停止
#    ./start.sh A [i|s|r]          # 开机自启：安装/状态/移除（systemd --user 或 XDG）
#
#  兼容旧版 llama.cpp 参数（--action up|convert|status|down|test 等）：
#    ./start.sh --action status
#    ./start.sh --action up --accel cpu --port 8081
#    ./start.sh --accel cpu --skip-setup --skip-test
#
#  ⚠ 本文件必须保持 LF 行尾（见 .gitattributes），否则报 bad interpreter
#
#  Linux 说明：
#   * IDS 抓包 / net_sensor 抓包需要 root 或 CAP_NET_RAW；防火墙封禁需要 root。
#   * 托盘图标为 Win32 专属，Linux 下 GUI 降级为仅浏览器访问；通知走 notify-send。
# =============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${SCRIPT_DIR}"
DEPLOY_PY="${ROOT}/deployment/llamacpp/deploy_llamacpp.py"

export PYTHONUTF8=1
export PYTHONIOENCODING=utf-8
export PYTHONPATH="${ROOT}${PYTHONPATH:+:${PYTHONPATH}}"

log()  { printf '\033[0;36m[step]\033[0m  %s\n' "$*"; }
ok()   { printf '\033[0;32m[ok]\033[0m    %s\n' "$*"; }
warn() { printf '\033[0;33m[warn]\033[0m  %s\n' "$*" >&2; }
die()  { printf '\033[0;31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

cd "${ROOT}" || die "无法进入目录 ${ROOT}"

_BT_PY_ENV="${BTAGENT_PYTHON:-${PYTHON:-}}"

# --- 找可用的 Python 3.10+（与 start.bat 的顺序对齐）--------------------------
_valid_python() {
  local exe="$1"
  [[ -n "${exe}" && -x "${exe}" ]] || return 1
  "${exe}" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
    >/dev/null 2>&1
}

find_python() {
  local candidates=(
    "${_BT_PY_ENV}"                                # 环境变量显式指定（BTAGENT_PYTHON / PYTHON）
    "${ROOT}/.venv/bin/python"                     # 项目内 venv
    "${ROOT}/venv/bin/python"
    "${ROOT}/../.venv/bin/python"                  # 同级布局
    "${ROOT}/../venv/bin/python"
    "${VIRTUAL_ENV:-}/bin/python"                  # 已激活的 venv
    "$(command -v python3 2>/dev/null || true)"
    "$(command -v python 2>/dev/null || true)"
    /usr/bin/python3
    /usr/local/bin/python3
  )
  local c
  for c in "${candidates[@]}"; do
    if _valid_python "${c}"; then echo "${c}"; return 0; fi
  done
  return 1
}

PYTHON="$(find_python)" || {
  echo "[X] 未找到 Python 3.10+。请安装，或创建虚拟环境：" >&2
  echo "    python3 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt" >&2
  echo "    或设置 BTAGENT_PYTHON=/path/to/python" >&2
  exit 1
}

# =============================================================================
#  旧版 llama.cpp 命令行接口（--action ... / --accel ... 等，向后兼容）
# =============================================================================
LLAMA_ACTION="up"
LLAMA_ACCEL="cuda"
LLAMA_CUDART="auto"
LLAMA_PORT=8080
LLAMA_CTX=4096
LLAMA_NGL=99
LLAMA_THREADS=6
LLAMA_SKIP_SETUP=0
LLAMA_SKIP_TEST=0
LLAMA_FORCE=0
LLAMA_MERGED=""

deploy() { "${PYTHON}" "${DEPLOY_PY}" "$@"; }

llama_health_wait() {
  log "等待 llama-server 就绪（端口 ${LLAMA_PORT}）…"
  deploy wait --host 127.0.0.1 --port "${LLAMA_PORT}" --timeout 180
}

llama_agent_test() {
  log "Agent 冒烟测试（backend=llamacpp）…"
  local alert_file="${ROOT}/deployment/llamacpp/smoke_alert.txt"
  [[ -f "${alert_file}" ]] || die "缺少冒烟告警文件: ${alert_file}"
  ( cd "${ROOT}" && "${PYTHON}" agent/agent.py --backend llamacpp \
      --alert-file "${alert_file}" ) || warn "Agent 返回非零退出码（可忽略，详见输出）"
}

llama_action_up() {
  if [[ ${LLAMA_SKIP_SETUP} -eq 0 ]]; then
    log "llama.cpp setup（accel=${LLAMA_ACCEL}，cudart=${LLAMA_CUDART}，预编译）"
    deploy setup --mode prebuilt --accel "${LLAMA_ACCEL}" --cudart "${LLAMA_CUDART}" \
      || die "llama.cpp setup 失败"
  else
    warn "跳过 llama.cpp setup（--skip-setup）"
  fi
  local conv_args=(convert --quant Q4_K_M)
  [[ ${LLAMA_FORCE} -eq 1 ]] && conv_args+=(--force)
  [[ -n "${LLAMA_MERGED}" ]] && conv_args+=(--merged "${LLAMA_MERGED}")
  log "转换 HF 全权重 → GGUF → Q4_K_M"
  deploy "${conv_args[@]}" || die "GGUF 转换失败"
  log "启动 llama-server"
  deploy serve --host 127.0.0.1 --port "${LLAMA_PORT}" --ctx "${LLAMA_CTX}" \
    --ngl "${LLAMA_NGL}" --threads "${LLAMA_THREADS}" || die "llama-server 启动失败"
  llama_health_wait || die "llama-server 健康检查超时"
  ok "服务已就绪: http://127.0.0.1:${LLAMA_PORT}（OpenAI 兼容 /v1/chat/completions）"
  [[ ${LLAMA_SKIP_TEST} -eq 0 ]] && llama_agent_test
  ok "完成。停止服务: ./start.sh --action down"
}

run_llama_legacy() {
  case "${LLAMA_ACTION}" in
    up)
      llama_action_up
      ;;
    convert)
      local conv_args=(convert --quant Q4_K_M)
      [[ ${LLAMA_FORCE} -eq 1 ]] && conv_args+=(--force)
      [[ -n "${LLAMA_MERGED}" ]] && conv_args+=(--merged "${LLAMA_MERGED}")
      deploy "${conv_args[@]}" || return 1
      ok "GGUF 转换完成"
      ;;
    status)
      deploy status --port "${LLAMA_PORT}" || true
      if command -v curl >/dev/null 2>&1 \
         && curl -sf -m 5 "http://127.0.0.1:${LLAMA_PORT}/health" >/dev/null; then
        ok "健康检查通过: $(curl -sf -m 5 "http://127.0.0.1:${LLAMA_PORT}/health")"
      else
        warn "服务未响应 /health"
      fi
      ;;
    down)
      deploy stop || return 1
      ok "已停止"
      ;;
    test)
      llama_agent_test
      ok "测试完成"
      ;;
    *)
      die "--action 只支持 up|convert|status|down|test"
      ;;
  esac
}

# 若第一个参数以 -- / -h 开头，走旧版 llama.cpp 参数解析
if [[ $# -gt 0 && "$1" == -* ]]; then
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --action)     LLAMA_ACTION="${2:?}"; shift 2 ;;
      --accel)      LLAMA_ACCEL="${2:?}"; shift 2 ;;
      --cudart)     LLAMA_CUDART="${2:?}"; shift 2 ;;
      --port)       LLAMA_PORT="${2:?}"; shift 2 ;;
      --ctx)        LLAMA_CTX="${2:?}"; shift 2 ;;
      --ngl)        LLAMA_NGL="${2:?}"; shift 2 ;;
      --threads)    LLAMA_THREADS="${2:?}"; shift 2 ;;
      --merged)     LLAMA_MERGED="${2:?}"; shift 2 ;;
      --skip-setup) LLAMA_SKIP_SETUP=1; shift ;;
      --skip-test)  LLAMA_SKIP_TEST=1; shift ;;
      --force)      LLAMA_FORCE=1; shift ;;
      -h|--help)    sed -n '2,34p' "${BASH_SOURCE[0]}"; exit 0 ;;
      *)            die "未知参数: $1" ;;
    esac
  done
  [[ -f "${DEPLOY_PY}" ]] || die "缺少部署工具: ${DEPLOY_PY}"
  run_llama_legacy
  exit $?
fi

# =============================================================================
#  与 start.bat 对等的菜单动作
# =============================================================================
ask() {  # ask <提示> <默认值>
  local prompt="$1" default="${2:-}" ans=""
  if [[ -n "${default}" ]]; then
    read -r -p "${prompt} [默认 ${default}]: " ans || true
  else
    read -r -p "${prompt}: " ans || true
  fi
  echo "${ans:-${default}}"
}

act1() {  # 环境自检 + 全量自检
  echo
  echo "=== [1] 环境检查 ==="
  "${PYTHON}" -c "import sys; print('Python', sys.version.split()[0], '|', sys.executable)"
  "${PYTHON}" -m ids.cli backends
  "${PYTHON}" -m firewall.cli status
  echo
  echo "=== 全量模块自检（约 1-2 分钟）==="
  "${PYTHON}" tools/run_selftests.py
}

act2() {  # IDS 实时抓包 + 自动封禁
  echo
  echo "=== [2] IDS 实时抓包 + 自动封禁 ==="
  echo "提示：原始抓包需要 root（或 CAP_NET_RAW）；真实封禁需要 root，否则后端会拒绝并说明原因。"
  local secs="${1:-}"
  if [[ -z "${secs}" && "${INTERACTIVE:-0}" == "1" ]]; then
    secs="$(ask '抓包秒数' 300)"
  fi
  secs="${secs:-300}"
  mkdir -p logs
  "${PYTHON}" -m ids.cli sniff --seconds "${secs}" --block --out logs/ids_hits.jsonl
}

act3() {  # 连接监控 net_sensor 循环
  echo
  echo "=== [3] 连接监控 net_sensor（循环）==="
  local iv="${1:-}" usellm="N"
  if [[ -z "${iv}" && "${INTERACTIVE:-0}" == "1" ]]; then
    iv="$(ask '采样间隔秒' 15)"
  fi
  iv="${iv:-15}"
  if [[ "${INTERACTIVE:-0}" == "1" ]]; then
    usellm="$(ask '是否调用本地 LLM 研判? (y/N)' N)"
  fi
  mkdir -p logs
  local args=(tools/net_sensor.py --loop --interval "${iv}" --notify
              --log-file logs/net_sensor.log)
  [[ "${usellm,,}" == "y" ]] && args+=(--llm)
  "${PYTHON}" "${args[@]}"
}

act4() {  # P2P 多主机节点
  echo
  echo "=== [4] P2P 多主机节点（无中心协调器）==="
  local hostid nid pport peers
  hostid="$(hostname 2>/dev/null || echo linux)"
  nid="${1:-}"
  [[ -z "${nid}" && "${INTERACTIVE:-0}" == "1" ]] && nid="$(ask '节点 id' "${hostid}")"
  nid="${nid:-${hostid}}"
  pport=""
  [[ "${INTERACTIVE:-0}" == "1" ]] && pport="$(ask '监听端口' 8200)"
  pport="${pport:-8200}"
  peers=""
  [[ "${INTERACTIVE:-0}" == "1" ]] && peers="$(ask 'peers 文件' peers.json)"
  peers="${peers:-peers.json}"
  mkdir -p logs
  if [[ -f "${peers}" ]]; then
    "${PYTHON}" -m p2p.cli node --id "${nid}" --port "${pport}" --peers "${peers}" \
      --state "logs/p2p_${nid}.json"
  else
    echo "[i] ${peers} 不存在 —— 以无对端（仅监听）模式启动"
    "${PYTHON}" -m p2p.cli node --id "${nid}" --port "${pport}" \
      --state "logs/p2p_${nid}.json"
  fi
}

act5() {  # Agent 研判一条告警
  echo
  echo "=== [5] Agent 研判一条告警 ==="
  local alert="${1:-}"
  [[ -z "${alert}" && "${INTERACTIVE:-0}" == "1" ]] && \
    alert="$(ask '告警文件' actions/examples/alert_fin_ws.txt)"
  alert="${alert:-actions/examples/alert_fin_ws.txt}"
  if [[ ! -f "${alert}" ]]; then
    echo "[X] 文件不存在: ${alert}"
    return 1
  fi
  mkdir -p logs
  "${PYTHON}" -m agent.agent --alert-file "${alert}" --out logs/agent_triage.txt
  local rc=$?
  echo "结果已写入 logs/agent_triage.txt"
  return ${rc}
}

act6() {  # 只读 GUI 控制台
  echo
  echo "=== [6] 只读 GUI 控制台 ==="
  echo "令牌见下方输出；只读模式下所有写接口返回 403。Ctrl+C 停止。"
  echo "（Linux 下无系统托盘，自动降级为浏览器访问；需要图形会话或手动复制 URL）"
  "${PYTHON}" gui/server.py --read-only --open
}

act7() {  # 防火墙封禁状态
  echo
  echo "=== [7] 防火墙封禁状态 ==="
  "${PYTHON}" -m firewall.cli status
}

act8() {  # 社工投递面检查
  echo
  echo "=== [8] 社工投递面检查（附件 / URL / U 盘）==="
  local target="${1:-}"
  if [[ -z "${target}" && "${INTERACTIVE:-0}" == "1" ]]; then
    target="$(ask '文件 / 目录 / URL 路径' '')"
  fi
  if [[ -z "${target}" ]]; then
    echo "[X] 没有可检查的对象 —— 用法: ./start.sh 8 <path-or-url>"
    return 2
  fi
  if [[ "${target}" =~ ^https?:// ]]; then
    "${PYTHON}" -m soceng.cli url "${target}"
  elif [[ -d "${target}" ]]; then
    "${PYTHON}" -m soceng.cli usb "${target}"
  else
    "${PYTHON}" -m soceng.cli attach "${target}"
  fi
}

llama_auto_accel() {
  if [[ -n "${ACCEL:-}" ]]; then echo "${ACCEL}"; return; fi
  if command -v nvidia-smi >/dev/null 2>&1 && nvidia-smi -L >/dev/null 2>&1; then
    echo "cuda"
  elif [[ -e /dev/nvidia0 || -d /usr/local/cuda ]]; then
    echo "cuda"
  else
    echo "cpu"
  fi
}

act9() {  # 本地模型服务（llama.cpp）
  echo
  echo "=== [9] 本地模型服务（llama.cpp）==="
  echo "首次运行会下载预编译 llama.cpp 并转换 GGUF，可能较久。"
  LLAMA_ACTION="up"
  LLAMA_ACCEL="${ACCEL:-$(llama_auto_accel)}"
  LLAMA_CUDART="${CUDART:-auto}"
  LLAMA_PORT="${PORT:-8080}"
  LLAMA_CTX="${CTX:-4096}"
  LLAMA_NGL="${NGL:-99}"
  LLAMA_THREADS="${THREADS:-$(nproc 2>/dev/null || echo 6)}"
  LLAMA_SKIP_SETUP="${SKIP_SETUP:-0}"
  LLAMA_SKIP_TEST="${SKIP_TEST:-0}"
  LLAMA_FORCE="${FORCE:-0}"
  LLAMA_MERGED="${MERGED:-}"
  log "自动选择加速后端: ${LLAMA_ACCEL}（可用 ACCEL=cpu|cuda|vulkan 覆盖）"
  llama_action_up
}

actM() {  # llama.cpp 模型注册表
  echo
  echo "=== [M] llama.cpp 模型注册表 ==="
  local sub="${1:-l}"
  if [[ -z "${1:-}" && "${INTERACTIVE:-0}" == "1" ]]; then
    sub="$(ask '[l]ist / [u]se <name> / [d]octor' l)"
  fi
  case "${sub,,}" in
    u|use)
      local mname
      mname="$(ask '模型名（见 list）' '')"
      if [[ -z "${mname}" ]]; then
        echo "没有输入模型名"
        return 2
      fi
      "${PYTHON}" -m agent.models use "${mname}" --apply
      ;;
    d|doctor)
      "${PYTHON}" -m agent.models doctor
      ;;
    *)
      "${PYTHON}" -m agent.models list
      "${PYTHON}" -m agent.models doctor
      ;;
  esac
}

actD() {  # 一键部署 + 后台启动全模块
  echo
  echo "=== [D] 一键部署：依赖检查 → 工具发现 → 后台启动全模块 → 打开 GUI ==="
  "${PYTHON}" tools/deploy.py --discover --wire --start --profile full --open
}

actB() {  # 后台守护（normal）
  echo
  echo "=== [B] 后台守护启动（normal 配置）==="
  echo "日志在 logs/run/*.out；低优先级运行；GUI 地址见下方输出。"
  "${PYTHON}" tools/daemon.py start --profile normal --open
}

actL() {  # 后台守护（light）
  echo
  echo "=== [L] 后台守护启动（LIGHT：仅监控 + GUI）==="
  "${PYTHON}" tools/daemon.py start --profile light --open
}

actS() {
  echo
  echo "=== [S] 后台守护状态 ==="
  "${PYTHON}" tools/daemon.py status
}

actX() {
  echo
  echo "=== [X] 停止后台守护 ==="
  "${PYTHON}" tools/daemon.py stop
}

actA() {  # 开机自启
  echo
  echo "=== [A] 登录自启（Linux: systemd --user 或 XDG autostart）==="
  local sub="${1:-s}"
  if [[ -z "${1:-}" && "${INTERACTIVE:-0}" == "1" ]]; then
    sub="$(ask 'install / status / remove? [i/s/r]' s)"
  fi
  case "${sub,,}" in
    i|install) "${PYTHON}" tools/daemon.py autostart install ;;
    r|remove)  "${PYTHON}" tools/daemon.py autostart remove ;;
    *)         "${PYTHON}" tools/daemon.py autostart status ;;
  esac
}

show_menu() {
  echo
  echo "============================================================"
  echo "  blue-team-agent  |  ${PYTHON}"
  echo "============================================================"
  echo "  [1] 环境自检 + 全量模块自检（selftest）"
  echo "  [2] 主机防御：IDS 实时抓包 + 自动封禁（需 root 才真封）"
  echo "  [3] 连接监控：net_sensor 循环（可选 LLM 研判）"
  echo "  [4] 多主机：P2P 节点（无中心协调器）"
  echo "  [5] Agent 研判一条告警"
  echo "  [6] 只读 GUI 控制台（Linux 下无托盘，走浏览器）"
  echo "  [7] 防火墙封禁状态"
  echo "  [8] 社工投递面检查（附件 / URL / U 盘）"
  echo "  [9] 本地模型服务 llama.cpp（自动选 cuda/cpu）"
  echo "  [M] llama.cpp 模型注册表：list / use <name> / doctor"
  echo "  [D] 一键部署：依赖 → 工具发现 → 后台启动全模块"
  echo "  [B] 后台守护：普通配置 ids+monitor+p2p+fw-expire+GUI"
  echo "  [L] 后台守护：LIGHT 轻量配置（monitor+GUI）"
  echo "  [S] 后台守护：状态（CPU / 内存 / GUI 地址）"
  echo "  [X] 后台守护：全部停止"
  echo "  [A] 登录自启：安装 / 状态 / 移除"
  echo "  [0] 退出"
  echo "============================================================"
}

dispatch() {  # dispatch <动作名/编号> [附加参数...]
  local key="$1"; shift || true
  case "${key,,}" in
    1|selftest) act1 "$@" ;;
    2|guard)    act2 "$@" ;;
    3|monitor)  act3 "$@" ;;
    4|p2p)      act4 "$@" ;;
    5|agent)    act5 "$@" ;;
    6|gui)      act6 "$@" ;;
    7|fw)       act7 "$@" ;;
    8|soceng)   act8 "$@" ;;
    9|llm|serve) act9 "$@" ;;
    m|model|models) actM "$@" ;;
    d|deploy|all) actD "$@" ;;
    b|bg)       actB "$@" ;;
    l|light)    actL "$@" ;;
    s|status)   actS "$@" ;;
    x|stop)     actX "$@" ;;
    a|autostart) actA "$@" ;;
    0|q|quit)   return 0 ;;
    *) return 127 ;;
  esac
}

# --- 非交互：按参数执行一次 ---------------------------------------------------
if [[ $# -gt 0 ]]; then
  KEY="$1"; shift
  # 允许 `./start.sh 2 60`、`./start.sh 8 /path` 这类带附加参数的动作
  dispatch "${KEY}" "$@"
  RC=$?
  if [[ ${RC} -eq 127 ]]; then
    die "未知动作: ${KEY}（可用: 1-9 / M / D / B / L / S / X / A / 0）"
  fi
  exit ${RC}
fi

# --- 交互菜单 ----------------------------------------------------------------
INTERACTIVE=1
while true; do
  show_menu
  read -r -p "请选择 [0-9/M/D/B/L/S/X/A/0]: " CH || exit 0
  if [[ -z "${CH:-}" ]]; then continue; fi
  case "${CH,,}" in
    0|q|quit) echo "bye"; exit 0 ;;
  esac
  dispatch "${CH}"
  RC=$?
  if [[ ${RC} -eq 127 ]]; then
    echo "无效输入: ${CH}"
    continue
  fi
  echo
  echo "--- 完成（退出码 ${RC}）---"
  read -r -p "按回车返回菜单…" _ || true
done
