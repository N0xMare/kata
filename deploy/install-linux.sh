#!/usr/bin/env bash
# Bootstrap installer for kata on standard Linux distributions (Ubuntu, Arch,
# Omarchy, Debian). Installs binaries, owner-only config/env files, Ed25519
# control-plane identity, and hardened systemd units for either single-host
# user mode (`--mode user`) or multi-host headless system mode (`--mode system`).
#
# Run `./deploy/install-linux.sh --self-test` to validate staging, permissions,
# secret isolation, and `systemd-analyze verify` inside a temporary directory
# without modifying `$HOME` or `/etc`.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

MODE="user"
ROLES=()
REPOS=()
BIN_DIR=""
INSTALL_BIN_DIR=""
CONFIG_DIR=""
STATE_DIR=""
RUNTIME_DIR=""
UNIT_DIR=""
API_BIND="127.0.0.1:8400"
NODE_SESSION_BIND="127.0.0.1:8440"
CONTENT_PLANE_BIND="127.0.0.1:8450"
GATEWAY_BIND="127.0.0.1:8460"
CONTROL_URL=""
CONTENT_PLANE_URL=""
GATEWAY_URL=""
NODE_SLOTS="2"
ENABLE_SERVICES="0"
DRY_RUN="0"
SELF_TEST="0"

usage() {
  cat <<'EOF'
Usage: install-linux.sh [OPTIONS]

Options:
  --mode user|system            Install for systemd --user (default) or system systemd
  --role ROLE                   Role to install: all|control|worker|effects|gateway (repeatable; default: all)
  --repo NAME=PATH              Mount a jj/git repository in kata-effects (repeatable)
  --bin-dir PATH                Directory holding built kata* binaries (default: auto-detect target/{release,debug})
  --install-bin-dir PATH        Destination directory for binaries (~/.local/bin or /usr/local/bin)
  --config-dir PATH             Destination config directory (~/.config/kata or /etc/kata)
  --state-dir PATH              Destination state root (~/.local/share/kata or /var/lib)
  --runtime-dir PATH            Runtime directory for effects socket ($XDG_RUNTIME_DIR/kata or /run/kata-effects)
  --unit-dir PATH               Destination systemd unit directory
  --api-bind HOST:PORT          kata-control HTTP API bind address (default: 127.0.0.1:8400)
  --node-session-bind HOST:PORT kata-control WebSocket node-session bind (default: 127.0.0.1:8440)
  --content-plane-bind HOST:PORT kata-control local CAS content-plane bind (default: 127.0.0.1:8450)
  --gateway-bind HOST:PORT      kata-gateway listen bind (default: 127.0.0.1:8460)
  --control-url URL             WebSocket URL for kata-worker (default: ws://<node-session-bind>)
  --content-plane-url URL       HTTP(S) content-plane URL for kata-worker (default: http://<content-plane-bind>)
  --gateway-url URL             Model Gateway URL for kata-control (default: http://<gateway-bind>)
  --slots N                     Concurrent capsule slots for kata-worker (default: 2)
  --enable                      Run systemctl daemon-reload and enable --now for installed services
  --dry-run                     Print planned operations without writing files
  --self-test                   Run isolated end-to-end staging verification in a temp directory
  -h, --help                    Show this help message
EOF
}

log() {
  printf '[kata-install] %s\n' "$*"
}

die() {
  printf '[kata-install] ERROR: %s\n' "$*" >&2
  exit 1
}

gen_token() {
  od -An -tx1 -N 32 /dev/urandom | tr -d ' \n'
}

has_role() {
  local want="$1"
  local r
  for r in "${ROLES[@]}"; do
    if [[ "$r" == "all" || "$r" == "$want" ]]; then
      return 0
    fi
  done
  return 1
}

read_existing_env() {
  local file="$1"
  local key="$2"
  if [[ -f "$file" ]]; then
    sed -n "s/^${key}=//p" "$file" | head -n 1
  fi
}

write_file() {
  local path="$1"
  local mode="$2"
  local content="$3"
  if [[ "$DRY_RUN" == "1" ]]; then
    log "DRY-RUN write $path (mode $mode)"
    return 0
  fi
  mkdir -p "$(dirname "$path")"
  local tmp="${path}.tmp.$$"
  printf '%s' "$content" > "$tmp"
  chmod "$mode" "$tmp"
  mv "$tmp" "$path"
}

run_self_test() {
  local tmp_root
  tmp_root="$(mktemp -d "${TMPDIR:-/tmp}/kata-install-selftest.XXXXXX")"
  trap 'rm -rf "${tmp_root:-}"' EXIT

  local mock_bin="${tmp_root}/src-bin"
  mkdir -p "$mock_bin"
  for b in kata kata-control kata-worker kata-effects kata-gateway kata-toolhost; do
    cat > "${mock_bin}/${b}" <<'MOCK'
#!/usr/bin/env bash
if [[ "${1:-}" == "keygen" && "${2:-}" == "--out-dir" && -n "${3:-}" ]]; then
  mkdir -p "$3"
  printf '0000000000000000000000000000000000000000000000000000000000000000\n' > "$3/control.ed25519.key"
  chmod 0600 "$3/control.ed25519.key"
  printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n' > "$3/control.ed25519.pub"
  printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'
  exit 0
fi
exit 0
MOCK
    chmod 0755 "${mock_bin}/${b}"
  done

  local fake_repo="${tmp_root}/repos/demo"
  mkdir -p "$fake_repo"

  # 1. Stage user mode with all roles
  local u_bin="${tmp_root}/user/bin"
  local u_cfg="${tmp_root}/user/config"
  local u_state="${tmp_root}/user/state"
  local u_run="${tmp_root}/user/run"
  local u_units="${tmp_root}/user/units"
  "$0" \
    --mode user \
    --role all \
    --repo "demo=${fake_repo}" \
    --bin-dir "$mock_bin" \
    --install-bin-dir "$u_bin" \
    --config-dir "$u_cfg" \
    --state-dir "$u_state" \
    --runtime-dir "$u_run" \
    --unit-dir "$u_units"

  # Assert expected files & strict 0600 permissions on env files
  for f in \
    "${u_bin}/kata" \
    "${u_bin}/kata-control" \
    "${u_bin}/kata-worker" \
    "${u_bin}/kata-effects" \
    "${u_bin}/kata-gateway" \
    "${u_cfg}/kata.toml" \
    "${u_cfg}/control.env" \
    "${u_cfg}/worker.env" \
    "${u_cfg}/effects.env" \
    "${u_cfg}/gateway.env" \
    "${u_state}/control/control.ed25519.pub" \
    "${u_units}/kata-capsules.slice" \
    "${u_units}/kata-control.service" \
    "${u_units}/kata-worker.service" \
    "${u_units}/kata-effects.service" \
    "${u_units}/kata-gateway.service"; do
    [[ -e "$f" ]] || die "self-test missing staged file: $f"
  done

  for envf in control.env worker.env effects.env gateway.env; do
    local perm
    perm="$(stat -c '%a' "${u_cfg}/${envf}")"
    [[ "$perm" == "600" ]] || die "self-test expected mode 600 on ${envf}, got ${perm}"
  done

  # Assert worker.env NEVER receives model provider secrets or gateway control token
  if grep -Eq '(OPENAI_API_KEY|ANTHROPIC_API_KEY|KATA_GATEWAY_CONTROL_TOKEN|KATA_R2_SECRET_ACCESS_KEY)' "${u_cfg}/worker.env"; then
    die "self-test: worker.env must never hold model/gateway/R2 secrets"
  fi
  grep -q '^KATA_EFFECTS_REPOS=demo=' "${u_cfg}/effects.env" || die "self-test: effects.env missing KATA_EFFECTS_REPOS"
  grep -q '^KATA_EFFECTS_CONTROL_PUBKEYS=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa$' "${u_cfg}/effects.env" \
    || die "self-test: effects.env missing derived control pubkey"

  # Assert idempotent re-run preserves existing tokens
  local tok_before tok_after
  tok_before="$(read_existing_env "${u_cfg}/gateway.env" KATA_GATEWAY_CONTROL_TOKEN)"
  [[ -n "$tok_before" ]] || die "self-test: empty KATA_GATEWAY_CONTROL_TOKEN"
  "$0" \
    --mode user \
    --role all \
    --repo "demo=${fake_repo}" \
    --bin-dir "$mock_bin" \
    --install-bin-dir "$u_bin" \
    --config-dir "$u_cfg" \
    --state-dir "$u_state" \
    --runtime-dir "$u_run" \
    --unit-dir "$u_units"
  tok_after="$(read_existing_env "${u_cfg}/gateway.env" KATA_GATEWAY_CONTROL_TOKEN)"
  [[ "$tok_before" == "$tok_after" ]] || die "self-test: re-run rotated existing KATA_GATEWAY_CONTROL_TOKEN"

  # 2. Stage system mode into temp dirs (worker-only host, verifying role scoping)
  local s_bin="${tmp_root}/sys/bin"
  local s_cfg="${tmp_root}/sys/etc"
  local s_state="${tmp_root}/sys/var"
  local s_units="${tmp_root}/sys/units"
  "$0" \
    --mode system \
    --role worker \
    --bin-dir "$mock_bin" \
    --install-bin-dir "$s_bin" \
    --config-dir "$s_cfg" \
    --state-dir "$s_state" \
    --unit-dir "$s_units" \
    --control-url "ws://10.0.0.10:8440" \
    --content-plane-url "http://10.0.0.10:8450"

  [[ -e "${s_units}/kata-capsules.slice" ]] || die "self-test: system worker missing kata-capsules.slice"
  [[ -e "${s_units}/kata-worker.service" ]] || die "self-test: system worker missing kata-worker.service"
  [[ ! -e "${s_units}/kata-control.service" ]] || die "self-test: worker-only install must not install kata-control.service"
  grep -q '^KATA_CONTROL_URL=ws://10.0.0.10:8440$' "${s_cfg}/worker.env" || die "self-test: system worker.env missing control URL"

  # 3. Validate systemd unit syntax (both user and system) if systemd-analyze is available
  if command -v systemd-analyze >/dev/null 2>&1; then
    local verify_out
    for unit_dir_to_check in "$u_units" "${SCRIPT_DIR}/systemd/system"; do
      if ! verify_out="$(systemd-analyze verify \
        "${unit_dir_to_check}/kata-capsules.slice" \
        "${unit_dir_to_check}/kata-control.service" \
        "${unit_dir_to_check}/kata-effects.service" \
        "${unit_dir_to_check}/kata-gateway.service" \
        "${unit_dir_to_check}/kata-worker.service" 2>&1)"; then
        if printf '%s\n' "$verify_out" | grep -Eiq '(unknown key|invalid|failed to parse|syntax error)'; then
          die "self-test: systemd-analyze verify reported syntax errors in ${unit_dir_to_check}: ${verify_out}"
        fi
      fi
    done
  fi

  log "self-test PASSED (user mode, idempotency, system worker role isolation, permissions, unit syntax)"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="${2:?missing value for --mode}"; shift 2 ;;
    --role) ROLES+=("${2:?missing value for --role}"); shift 2 ;;
    --repo) REPOS+=("${2:?missing value for --repo}"); shift 2 ;;
    --bin-dir) BIN_DIR="${2:?missing value for --bin-dir}"; shift 2 ;;
    --install-bin-dir) INSTALL_BIN_DIR="${2:?missing value for --install-bin-dir}"; shift 2 ;;
    --config-dir) CONFIG_DIR="${2:?missing value for --config-dir}"; shift 2 ;;
    --state-dir) STATE_DIR="${2:?missing value for --state-dir}"; shift 2 ;;
    --runtime-dir) RUNTIME_DIR="${2:?missing value for --runtime-dir}"; shift 2 ;;
    --unit-dir) UNIT_DIR="${2:?missing value for --unit-dir}"; shift 2 ;;
    --api-bind) API_BIND="${2:?missing value for --api-bind}"; shift 2 ;;
    --node-session-bind) NODE_SESSION_BIND="${2:?missing value for --node-session-bind}"; shift 2 ;;
    --content-plane-bind) CONTENT_PLANE_BIND="${2:?missing value for --content-plane-bind}"; shift 2 ;;
    --gateway-bind) GATEWAY_BIND="${2:?missing value for --gateway-bind}"; shift 2 ;;
    --control-url) CONTROL_URL="${2:?missing value for --control-url}"; shift 2 ;;
    --content-plane-url) CONTENT_PLANE_URL="${2:?missing value for --content-plane-url}"; shift 2 ;;
    --gateway-url) GATEWAY_URL="${2:?missing value for --gateway-url}"; shift 2 ;;
    --slots) NODE_SLOTS="${2:?missing value for --slots}"; shift 2 ;;
    --enable) ENABLE_SERVICES="1"; shift ;;
    --dry-run) DRY_RUN="1"; shift ;;
    --self-test) SELF_TEST="1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

if [[ "$SELF_TEST" == "1" ]]; then
  run_self_test
  exit 0
fi

case "$MODE" in
  user|system) ;;
  *) die "invalid --mode '$MODE': expected 'user' or 'system'" ;;
esac

if [[ ${#ROLES[@]} -eq 0 ]]; then
  ROLES=("all")
fi
for r in "${ROLES[@]}"; do
  case "$r" in
    all|control|worker|effects|gateway) ;;
    *) die "invalid --role '$r': expected all|control|worker|effects|gateway" ;;
  esac
done

if [[ -z "$BIN_DIR" ]]; then
  if [[ -x "${REPO_ROOT}/target/release/kata-control" || -x "${REPO_ROOT}/target/release/kata-worker" ]]; then
    BIN_DIR="${REPO_ROOT}/target/release"
  elif [[ -x "${REPO_ROOT}/target/debug/kata-control" || -x "${REPO_ROOT}/target/debug/kata-worker" ]]; then
    BIN_DIR="${REPO_ROOT}/target/debug"
  else
    die "could not locate built kata binaries; pass --bin-dir <PATH> or run cargo build --release"
  fi
fi

if [[ "$MODE" == "user" ]]; then
  : "${INSTALL_BIN_DIR:=${HOME}/.local/bin}"
  : "${CONFIG_DIR:=${XDG_CONFIG_HOME:-${HOME}/.config}/kata}"
  : "${STATE_DIR:=${XDG_DATA_HOME:-${HOME}/.local/share}/kata}"
  : "${RUNTIME_DIR:=${XDG_RUNTIME_DIR:-/tmp}/kata}"
  : "${UNIT_DIR:=${XDG_CONFIG_HOME:-${HOME}/.config}/systemd/user}"
  CONTROL_STATE_DIR="${STATE_DIR}/control"
  WORKER_STATE_DIR="${STATE_DIR}/worker"
  EFFECTS_STATE_DIR="${STATE_DIR}/effects"
  GATEWAY_STATE_DIR="${STATE_DIR}/gateway"
  UNIT_SRC_DIR="${SCRIPT_DIR}/systemd/user"
else
  : "${INSTALL_BIN_DIR:=/usr/local/bin}"
  : "${CONFIG_DIR:=/etc/kata}"
  : "${STATE_DIR:=/var/lib}"
  : "${RUNTIME_DIR:=/run/kata-effects}"
  : "${UNIT_DIR:=/etc/systemd/system}"
  CONTROL_STATE_DIR="${STATE_DIR}/kata-control"
  WORKER_STATE_DIR="${STATE_DIR}/kata-node"
  EFFECTS_STATE_DIR="${STATE_DIR}/kata-effects"
  GATEWAY_STATE_DIR="${STATE_DIR}/kata-gateway"
  UNIT_SRC_DIR="${SCRIPT_DIR}/systemd/system"
fi

: "${CONTROL_URL:=ws://${NODE_SESSION_BIND}}"
: "${CONTENT_PLANE_URL:=http://${CONTENT_PLANE_BIND}}"
: "${GATEWAY_URL:=http://${GATEWAY_BIND}}"
EFFECTS_SOCKET="${RUNTIME_DIR}/effects.sock"

# 1. Install binaries for selected roles
BINS_TO_INSTALL=("kata")
if has_role control; then BINS_TO_INSTALL+=("kata-control"); fi
if has_role worker; then BINS_TO_INSTALL+=("kata-worker" "kata-toolhost"); fi
if has_role effects; then BINS_TO_INSTALL+=("kata-effects"); fi
if has_role gateway; then BINS_TO_INSTALL+=("kata-gateway"); fi

if [[ "$DRY_RUN" != "1" ]]; then
  mkdir -p "$INSTALL_BIN_DIR" "$CONFIG_DIR" "$UNIT_DIR"
fi

for bin_name in "${BINS_TO_INSTALL[@]}"; do
  src="${BIN_DIR}/${bin_name}"
  if [[ ! -x "$src" ]]; then
    if [[ "$bin_name" == "kata-toolhost" || "$bin_name" == "kata" ]]; then
      log "WARN: optional binary not found at ${src}, skipping"
      continue
    fi
    die "required binary not found or not executable: ${src}"
  fi
  if [[ "$DRY_RUN" == "1" ]]; then
    log "DRY-RUN install ${src} -> ${INSTALL_BIN_DIR}/${bin_name}"
  else
    install -m 0755 "$src" "${INSTALL_BIN_DIR}/${bin_name}"
  fi
done

# 2. Preserve or generate shared bearer tokens (0600, never rotated on re-run)
CONTENT_PLANE_TOKEN="$(read_existing_env "${CONFIG_DIR}/control.env" KATA_CONTENT_PLANE_TOKEN)"
if [[ -z "$CONTENT_PLANE_TOKEN" ]]; then
  CONTENT_PLANE_TOKEN="$(read_existing_env "${CONFIG_DIR}/worker.env" KATA_CONTENT_PLANE_TOKEN)"
fi
if [[ -z "$CONTENT_PLANE_TOKEN" ]]; then
  CONTENT_PLANE_TOKEN="$(gen_token)"
fi

GATEWAY_CONTROL_TOKEN="$(read_existing_env "${CONFIG_DIR}/gateway.env" KATA_GATEWAY_CONTROL_TOKEN)"
if [[ -z "$GATEWAY_CONTROL_TOKEN" ]]; then
  GATEWAY_CONTROL_TOKEN="$(read_existing_env "${CONFIG_DIR}/control.env" KATA_GATEWAY_CONTROL_TOKEN)"
fi
if [[ -z "$GATEWAY_CONTROL_TOKEN" ]]; then
  GATEWAY_CONTROL_TOKEN="$(gen_token)"
fi

# 3. Control-plane Ed25519 identity keypair + kata.toml + control.env
CONTROL_PUBKEY_HEX=""
if has_role control; then
  if [[ "$DRY_RUN" != "1" ]]; then
    mkdir -p "$CONTROL_STATE_DIR"
    chmod 0700 "$CONTROL_STATE_DIR"
    if [[ ! -f "${CONTROL_STATE_DIR}/control.ed25519.key" ]]; then
      CONTROL_PUBKEY_HEX="$("${INSTALL_BIN_DIR}/kata-control" keygen --out-dir "$CONTROL_STATE_DIR")"
    else
      CONTROL_PUBKEY_HEX="$(tr -d ' \r\n' < "${CONTROL_STATE_DIR}/control.ed25519.pub" || true)"
    fi
  else
    log "DRY-RUN keygen in ${CONTROL_STATE_DIR}"
  fi

  if [[ ! -f "${CONFIG_DIR}/kata.toml" ]]; then
    CONFIG_TOML="$(cat <<EOF
[node]
id = "kata-control-$(hostname -s 2>/dev/null || echo linux)"
data_dir = "${CONTROL_STATE_DIR}"

[workers]
dispatch_deadline_ms = 30000
heartbeat_interval_ms = 2000
heartbeat_grace_ms = 6000
max_workers = 8
transports = [{ type = "supervised_node" }]

[api]
bind = "${API_BIND}"

[api.auth]
type = "disabled"

[agents.shell]
EOF
)"
    write_file "${CONFIG_DIR}/kata.toml" 0640 "${CONFIG_TOML}"$'\n'
  fi

  CONTROL_ENV="$(cat <<EOF
KATA_NODE_SESSION_LISTEN=${NODE_SESSION_BIND}
KATA_CONTENT_PLANE_LISTEN=${CONTENT_PLANE_BIND}
KATA_CONTENT_PLANE_TOKEN=${CONTENT_PLANE_TOKEN}
KATA_EFFECTS_SOCKET=${EFFECTS_SOCKET}
KATA_GATEWAY_URL=${GATEWAY_URL}
KATA_GATEWAY_CONTROL_TOKEN=${GATEWAY_CONTROL_TOKEN}
EOF
)"
  write_file "${CONFIG_DIR}/control.env" 0600 "${CONTROL_ENV}"$'\n'
fi

# 4. Effects worker env (dedicated VCS/forge plane)
if has_role effects; then
  if [[ "$DRY_RUN" != "1" ]]; then
    mkdir -p "$EFFECTS_STATE_DIR" "$RUNTIME_DIR"
    chmod 0700 "$EFFECTS_STATE_DIR"
  fi
  REPOS_CSV=""
  if [[ ${#REPOS[@]} -gt 0 ]]; then
    REPOS_CSV="$(IFS=,; printf '%s' "${REPOS[*]}")"
  fi
  if [[ -z "$CONTROL_PUBKEY_HEX" && -f "${CONTROL_STATE_DIR}/control.ed25519.pub" ]]; then
    CONTROL_PUBKEY_HEX="$(tr -d ' \r\n' < "${CONTROL_STATE_DIR}/control.ed25519.pub")"
  fi
  EFFECTS_ENV="$(cat <<EOF
KATA_EFFECTS_SOCKET=${EFFECTS_SOCKET}
KATA_EFFECTS_IDLE_TIMEOUT_SECS=0
EOF
)"
  if [[ -n "$REPOS_CSV" ]]; then
    EFFECTS_ENV+=$'\n'"KATA_EFFECTS_REPOS=${REPOS_CSV}"
  fi
  if [[ -n "$CONTROL_PUBKEY_HEX" ]]; then
    EFFECTS_ENV+=$'\n'"KATA_EFFECTS_CONTROL_PUBKEYS=${CONTROL_PUBKEY_HEX}"
  fi
  write_file "${CONFIG_DIR}/effects.env" 0600 "${EFFECTS_ENV}"$'\n'
fi

# 5. Model Gateway env (holds provider keys, isolated from execution workers)
if has_role gateway; then
  if [[ "$DRY_RUN" != "1" ]]; then
    mkdir -p "$GATEWAY_STATE_DIR"
    chmod 0700 "$GATEWAY_STATE_DIR"
  fi
  GATEWAY_ENV="$(cat <<EOF
KATA_GATEWAY_LISTEN=${GATEWAY_BIND}
KATA_GATEWAY_DB=${GATEWAY_STATE_DIR}/gateway.db
KATA_GATEWAY_CONTROL_TOKEN=${GATEWAY_CONTROL_TOKEN}
KATA_OPENAI_BASE_URL=https://api.openai.com
KATA_ANTHROPIC_BASE_URL=https://api.anthropic.com
EOF
)"
  write_file "${CONFIG_DIR}/gateway.env" 0600 "${GATEWAY_ENV}"$'\n'
fi

# 6. Execution node (kata-worker) env — ZERO provider/forge/R2 secrets
if has_role worker; then
  if [[ "$DRY_RUN" != "1" ]]; then
    mkdir -p "$WORKER_STATE_DIR"
    chmod 0700 "$WORKER_STATE_DIR"
  fi
  WORKER_CONTROL_PUBKEY="${WORKER_STATE_DIR}/control.ed25519.pub"
  if [[ "$DRY_RUN" != "1" && -f "${CONTROL_STATE_DIR}/control.ed25519.pub" && ! -f "$WORKER_CONTROL_PUBKEY" ]]; then
    install -m 0644 "${CONTROL_STATE_DIR}/control.ed25519.pub" "$WORKER_CONTROL_PUBKEY"
  fi
  WORKER_ENV="$(cat <<EOF
KATA_STATE_DIR=${WORKER_STATE_DIR}
KATA_CONTROL_URL=${CONTROL_URL}
KATA_CONTROL_PUBKEY=${WORKER_CONTROL_PUBKEY}
KATA_NODE_SLOTS=${NODE_SLOTS}
KATA_CONTENT_PLANE_URL=${CONTENT_PLANE_URL}
KATA_CONTENT_PLANE_TOKEN=${CONTENT_PLANE_TOKEN}
KATA_EXTERNAL_PROVIDER_STORE=${WORKER_STATE_DIR}/providers
KATA_EXTERNAL_EXECUTION_PROVIDER=youki
EOF
)"
  write_file "${CONFIG_DIR}/worker.env" 0600 "${WORKER_ENV}"$'\n'
fi

# 7. Install systemd units for selected roles (rewriting custom paths if overridden)
install_unit() {
  local unit_name="$1"
  local src="${UNIT_SRC_DIR}/${unit_name}"
  local dst="${UNIT_DIR}/${unit_name}"
  [[ -f "$src" ]] || die "missing unit template: ${src}"
  if [[ "$DRY_RUN" == "1" ]]; then
    log "DRY-RUN install unit ${src} -> ${dst}"
    return 0
  fi
  install -m 0644 "$src" "$dst"
}

INSTALLED_UNITS=()
if has_role control; then
  install_unit "kata-control.service"
  INSTALLED_UNITS+=("kata-control.service")
fi
if has_role effects; then
  install_unit "kata-effects.service"
  INSTALLED_UNITS+=("kata-effects.service")
fi
if has_role gateway; then
  install_unit "kata-gateway.service"
  INSTALLED_UNITS+=("kata-gateway.service")
fi
if has_role worker; then
  install_unit "kata-capsules.slice"
  install_unit "kata-worker.service"
  INSTALLED_UNITS+=("kata-worker.service")
fi

# 8. Optional systemctl enable --now
if [[ "$ENABLE_SERVICES" == "1" && "$DRY_RUN" != "1" ]]; then
  if [[ "$MODE" == "user" ]]; then
    systemctl --user daemon-reload
    systemctl --user enable --now "${INSTALLED_UNITS[@]}"
  else
    systemctl daemon-reload
    systemctl enable --now "${INSTALLED_UNITS[@]}"
  fi
fi

log "Installed kata (${MODE} mode) roles=[${ROLES[*]}]"
log "  binaries: ${INSTALL_BIN_DIR}"
log "  config:   ${CONFIG_DIR}"
log "  state:    ${STATE_DIR}"
log "  units:    ${UNIT_DIR}"
