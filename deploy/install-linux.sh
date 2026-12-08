#!/usr/bin/env bash
# Bootstrap installer for kata on standard Linux distributions (Ubuntu, Arch,
# Omarchy, Debian). Installs binaries, owner-only config/env files, Ed25519
# control-plane identity, and hardened systemd units for either single-host
# user mode (`--mode user`) or multi-host headless system mode (`--mode system`).
#
# Run `bash ./deploy/install-linux.sh --self-test` to validate staging, permissions,
# secret isolation, unit path rewriting, and `systemd-analyze verify` inside a
# temporary directory without modifying `$HOME` or `/etc`.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

MODE="user"
ROLES=()
REPOS=()
BIN_DIR=""
MUSL_BIN_DIR=""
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
GATEWAY_URL_EXPLICIT="0"
GATEWAY_CONTROL_TOKEN_FILE=""
EFFECTS_SOCKET=""
EFFECTS_SOCKET_EXPLICIT="0"
STDLIB_DIR=""
ISOLATION="oci"
NODE_SLOTS="2"
NODE_SLOTS_EXPLICIT="0"
ENABLE_SERVICES="0"
DRY_RUN="0"
SELF_TEST="0"

MUSL_TARGET="x86_64-unknown-linux-musl"
MUSL_BUILD_HINT="cargo build --release --locked --target x86_64-unknown-linux-musl -p kata-toolhost"

usage() {
  cat <<'EOF'
Usage: install-linux.sh [OPTIONS]

Options:
  --mode user|system            Install for systemd --user (default) or system systemd
  --role ROLE                   Role to install: all|control|worker|effects|gateway (repeatable; default: all)
  --repo NAME=PATH              Mount a jj/git repository in kata-effects (repeatable)
  --isolation oci|microvm       Worker isolation class (default: oci, rootless pinned youki)
  --bin-dir PATH                Directory holding built kata* binaries (default: auto-detect target/{release,debug})
  --musl-bin-dir PATH           Directory holding static musl kata-toolhost / kata-harness / kata-vm-init
                                (default: target/x86_64-unknown-linux-musl/<profile of --bin-dir>)
  --install-bin-dir PATH        Destination directory for binaries (~/.local/bin or /usr/local/bin)
  --config-dir PATH             Destination config directory (~/.config/kata or /etc/kata)
  --state-dir PATH              Destination state root (~/.local/share/kata or /var/lib)
  --runtime-dir PATH            Runtime directory for effects socket ($XDG_RUNTIME_DIR/kata or /run/kata-effects)
  --unit-dir PATH               Destination systemd unit directory
  --stdlib-dir PATH             Starlark stdlib directory for kata-control (KATA_STDLIB_DIR)
  --api-bind HOST:PORT          kata-control HTTP API bind address (default: 127.0.0.1:8400)
  --node-session-bind HOST:PORT kata-control WebSocket node-session bind (default: 127.0.0.1:8440)
  --content-plane-bind HOST:PORT kata-control local CAS content-plane bind (default: 127.0.0.1:8450)
  --gateway-bind HOST:PORT      kata-gateway listen bind (default: 127.0.0.1:8460)
  --control-url URL             WebSocket URL for kata-worker (default: ws://<node-session-bind>)
  --content-plane-url URL       HTTP(S) content-plane URL for kata-worker (default: http://<content-plane-bind>)
  --gateway-url URL             Model Gateway URL for kata-control. Defaults to http://<gateway-bind>
                                only when the gateway role is installed on this host; with
                                --role control alone and no --gateway-url, control.env names no
                                gateway. Pass it for a remote or Cloudflare gateway (Topology B).
  --gateway-control-token-file PATH
                                File holding the gateway control bearer token (Topology B). Otherwise:
                                existing control.env, $KATA_GATEWAY_CONTROL_TOKEN, <config-dir>/gateway-control.token
  --effects-socket PATH         kata-effects socket (default: <runtime-dir>/effects.sock); emitted into
                                control.env when the effects role is installed or this flag is passed
  --slots N                     Concurrent capsule slots for kata-worker (default: 2)
  --enable                      Run systemctl daemon-reload, enable, then restart the installed services,
                                so a re-run over active units brings up the new binaries and env files
  --dry-run                     Print planned operations without writing files
  --self-test                   Run isolated end-to-end staging verification in a temp directory
  -h, --help                    Show this help message
EOF
}

log() {
  printf '[kata-install] %s\n' "$*"
}

warn() {
  printf '[kata-install] WARN: %s\n' "$*" >&2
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
    # Like systemd's EnvironmentFile=, the last assignment of KEY wins.
    sed -n "s/^${key}=//p" "$file" | tail -n 1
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
  local tmp
  tmp="$(umask 0077 && mktemp "${path}.tmp.XXXXXX")"
  printf '%s' "$content" > "$tmp"
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$path"
}

# A key an execution node must never hold: provider API keys, forge tokens, R2
# credentials, the gateway control token. worker.env stays secret-free
# (file-path reference `KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE` is allowed).
is_worker_secret_key() {
  case "$1" in
    KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE) return 1 ;;
    *_API_KEY|*SECRET*|*ACCESS_KEY*|*TOKEN*|KATA_R2_*|GH_*|GITHUB_*) return 0 ;;
    *) return 1 ;;
  esac
}

# Writes an owner-only (0600) env file: CONTENT first, then the last existing
# assignment of every KEY that is neither emitted in CONTENT nor named in OWNED.
# Operator-added keys (ANTHROPIC_API_KEY, KATA_R2_*, KATA_STDLIB_DIR, ...) thus
# survive an idempotent re-run, while a key the installer owns is dropped when
# this run does not emit it. With DROP_SECRETS=1 a preserved secret is dropped.
write_env() {
  local path="$1" drop_secrets="$2" content="$3"
  shift 3
  local key_re='^([A-Za-z_][A-Za-z0-9_]*)='
  local -A skip=() last=()
  local -a order=()
  local k line preserved=""
  for k in "$@"; do skip["$k"]=1; done
  while IFS= read -r line; do
    if [[ "$line" =~ $key_re ]]; then skip["${BASH_REMATCH[1]}"]=1; fi
  done <<< "$content"
  if [[ -f "$path" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      [[ "$line" =~ $key_re ]] || continue
      k="${BASH_REMATCH[1]}"
      [[ -z "${skip[$k]:-}" ]] || continue
      [[ -n "${last[$k]+set}" ]] || order+=("$k")
      last["$k"]="$line"
    done < "$path"
  fi
  for k in "${order[@]}"; do
    if [[ "$drop_secrets" == "1" ]] && is_worker_secret_key "$k"; then
      warn "dropping secret key ${k} from ${path}: execution nodes never hold secrets"
      continue
    fi
    preserved+="${last[$k]}"$'\n'
  done
  write_file "$path" 0600 "${content}"$'\n'"${preserved}"
}

# A deterministic, GC-safe PATH for daemons under systemd (whose default PATH
# lacks nix, jj, git and gh on Nix-managed hosts): the install dir, the user's
# profiles in user mode, the default Nix profile and the standard system
# directories — never a /nix/store path a garbage collection could remove.
service_path() {
  local -a dirs=("$INSTALL_BIN_DIR")
  if [[ "$MODE" == "user" ]]; then
    dirs+=("${HOME}/.local/bin" "${HOME}/.nix-profile/bin")
  fi
  dirs+=(/nix/var/nix/profiles/default/bin /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin)
  local -A seen=()
  local d out=""
  for d in "${dirs[@]}"; do
    [[ -n "$d" && -z "${seen[$d]:-}" ]] || continue
    seen["$d"]=1
    out+="${out:+:}${d}"
  done
  printf '%s' "$out"
}

# Atomically installs SRC as DST (0755) by staging a sibling temp file and
# renaming it over DST. An existing DST symlink (e.g. ~/.local/bin/kata ->
# target/release/kata) is replaced by a regular file, never written through to
# SRC; only a DST that already IS SRC (same inode, not a symlink) is skipped.
install_bin() {
  local src="$1" dst="$2"
  if [[ "$DRY_RUN" == "1" ]]; then
    log "DRY-RUN install ${src} -> ${dst}"
    return 0
  fi
  if [[ ! -L "$dst" && "$src" -ef "$dst" ]]; then
    log "${dst} is already ${src}, skipping"
    return 0
  fi
  local tmp="${dst}.tmp.$$"
  install -m 0755 "$src" "$tmp"
  mv -fT "$tmp" "$dst"
}

is_dynamic_elf() {
  if ! command -v readelf >/dev/null 2>&1; then
    warn "readelf not found on PATH; cannot verify whether $1 is statically linked"
    return 1
  fi
  readelf -l "$1" 2>/dev/null | grep -q 'INTERP'
}

# Prints the first statically linked NAME found in MUSL_BIN_DIR, then BIN_DIR.
# A dynamically linked candidate is refused: a capsule or microVM guest has no
# host loader to run it.
resolve_static_bin() {
  local name="$1" dir cand
  for dir in "$MUSL_BIN_DIR" "$BIN_DIR"; do
    [[ -n "$dir" ]] || continue
    cand="${dir}/${name}"
    [[ -x "$cand" ]] || continue
    if is_dynamic_elf "$cand"; then
      warn "${cand} is dynamically linked and cannot run in a capsule; build it static with: ${MUSL_BUILD_HINT/kata-toolhost/$name}"
      continue
    fi
    printf '%s' "$cand"
    return 0
  done
  warn "no static ${name} found in ${MUSL_BIN_DIR:-<no musl dir>} or ${BIN_DIR}, skipping; build it with: ${MUSL_BUILD_HINT/kata-toolhost/$name}"
  return 1
}

# Renders a unit template, rewriting its default paths to this install's
# --state-dir / --config-dir / --install-bin-dir when they differ from the
# defaults the template names. A default install keeps the portable specifiers.
render_unit() {
  local src="$1" content from to
  content="$(<"$src")"
  local -a pairs=()
  if [[ "$MODE" == "user" ]]; then
    pairs=(
      "%h/.local/share/kata" "$STATE_DIR" "${HOME}/.local/share/kata"
      "%E/kata" "$CONFIG_DIR" "${XDG_CONFIG_HOME:-${HOME}/.config}/kata"
      "%h/.local/bin" "$INSTALL_BIN_DIR" "${HOME}/.local/bin"
    )
  else
    pairs=(
      "/usr/local/bin" "$INSTALL_BIN_DIR" "/usr/local/bin"
      "/etc/kata" "$CONFIG_DIR" "/etc/kata"
      "/var/lib/kata-control" "$CONTROL_STATE_DIR" "/var/lib/kata-control"
      "/var/lib/kata-node" "$WORKER_STATE_DIR" "/var/lib/kata-node"
      "/var/lib/kata-effects" "$EFFECTS_STATE_DIR" "/var/lib/kata-effects"
      "/var/lib/kata-gateway" "$GATEWAY_STATE_DIR" "/var/lib/kata-gateway"
    )
  fi
  local i
  for ((i = 0; i < ${#pairs[@]}; i += 3)); do
    from="${pairs[i]}"
    to="${pairs[i + 1]}"
    [[ "$to" != "${pairs[i + 2]}" ]] || continue
    # A literal '%' in a unit file is the specifier escape '%%'.
    to="${to//%/%%}"
    content="${content//"$from"/"$to"}"
  done
  printf '%s\n' "$content"
}

# Writes a mock kata binary whose shebang is the running bash itself, so the
# self-test runs on hosts and hermetic Nix/OCI containers alike (no /usr/bin/env).
write_mock_bin() {
  local path="$1" marker="$2"
  {
    printf '#!%s\n' "$(command -v bash)"
    printf '# mock-marker: %s\n' "$marker"
    cat <<'MOCK'
if [[ "${1:-}" == "keygen" && "${2:-}" == "--out-dir" && -n "${3:-}" ]]; then
  mkdir -p "$3"
  printf '1\n' > "$3/IDENTITY_FORMAT"
  chmod 0600 "$3/IDENTITY_FORMAT"
  printf '0000000000000000000000000000000000000000000000000000000000000000\n' > "$3/control.ed25519.key"
  chmod 0600 "$3/control.ed25519.key"
  printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n' > "$3/control.ed25519.pub"
  printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'
  exit 0
fi
if [[ "${1:-}" == "sandbox" && "${2:-}" == "install-external-provider" ]]; then
  stage="${!#}"
  [[ -x "$stage/kata-provider-youki" && -x "$stage/kata-oci-hook" ]] || exit 3
  mkdir -p "$KATA_EXTERNAL_PROVIDER_STORE/mock-entry"
  cp -R "$stage/." "$KATA_EXTERNAL_PROVIDER_STORE/mock-entry/"
  printf 'export KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS=mock-provider-address\n'
  exit 0
fi
exit 0
MOCK
  } > "$path"
  chmod 0755 "$path"
}

st_fail() {
  die "self-test: $*"
}

st_expect_line() {
  local file="$1" re="$2"
  grep -Eq "$re" "$file" || st_fail "${file} lacks a line matching /${re}/:"$'\n'"$(cat "$file")"
}

st_refuse_line() {
  local file="$1" re="$2"
  if grep -Eq "$re" "$file"; then
    st_fail "${file} must not match /${re}/:"$'\n'"$(cat "$file")"
  fi
}

st_mode() {
  local path="$1" want="$2" got
  got="$(stat -c '%a' "$path")"
  [[ "$got" == "$want" ]] || st_fail "expected mode ${want} on ${path}, got ${got}"
}

run_self_test() {
  local tmp_root
  tmp_root="$(mktemp -d "${TMPDIR:-/tmp}/kata-install-selftest.XXXXXX")"
  trap 'rm -rf "${tmp_root:-}"' EXIT
  # The installer under test must never read the caller's gateway token.
  unset KATA_GATEWAY_CONTROL_TOKEN

  local mock_bin="${tmp_root}/src-bin"
  local musl_bin="${tmp_root}/musl-bin"
  mkdir -p "$mock_bin" "$musl_bin"
  local b
  for b in kata kata-control kata-worker kata-effects kata-gateway kata-toolhost kata-harness \
    kata-provider-youki kata-oci-hook kata-provider-firecracker kata-vm-init; do
    write_mock_bin "${mock_bin}/${b}" "glibc-${b}"
  done
  write_mock_bin "${musl_bin}/kata-toolhost" "musl-kata-toolhost"
  write_mock_bin "${musl_bin}/kata-harness" "musl-kata-harness"
  write_mock_bin "${musl_bin}/kata-vm-init" "musl-kata-vm-init"
  cp "${mock_bin}/kata-control" "${tmp_root}/kata-control.orig"

  local fake_repo="${tmp_root}/repos/demo"
  mkdir -p "$fake_repo"

  # 1. User mode, all roles, custom paths; kata-control pre-installed as a
  #    symlink back into the build directory (the dogfooding layout).
  local u_bin="${tmp_root}/user/bin"
  local u_cfg="${tmp_root}/user/config"
  local u_state="${tmp_root}/user/state"
  local u_run="${tmp_root}/user/run"
  local u_units="${tmp_root}/user/units"
  mkdir -p "$u_bin"
  ln -s "${mock_bin}/kata-control" "${u_bin}/kata-control"
  local -a user_args=(
    --mode user --role all --repo "demo=${fake_repo}"
    --bin-dir "$mock_bin" --musl-bin-dir "$musl_bin"
    --install-bin-dir "$u_bin" --config-dir "$u_cfg" --state-dir "$u_state"
    --runtime-dir "$u_run" --unit-dir "$u_units"
  )
  bash "$0" "${user_args[@]}"

  local f
  for f in \
    "${u_bin}/kata" "${u_bin}/kata-control" "${u_bin}/kata-worker" "${u_bin}/kata-effects" \
    "${u_bin}/kata-gateway" "${u_bin}/kata-toolhost" "${u_bin}/kata-harness" \
    "${u_cfg}/kata.toml" "${u_cfg}/control.env" "${u_cfg}/worker.env" "${u_cfg}/effects.env" \
    "${u_cfg}/gateway.env" "${u_state}/control/identity/control.ed25519.pub" \
    "${u_state}/control/identity/IDENTITY_FORMAT" "${u_state}/worker/provider.env" \
    "${u_units}/kata-capsules.slice" "${u_units}/kata-control.service" \
    "${u_units}/kata-worker.service" "${u_units}/kata-effects.service" \
    "${u_units}/kata-gateway.service"; do
    [[ -e "$f" ]] || st_fail "missing staged file: $f"
  done
  for f in control.env worker.env effects.env gateway.env; do
    st_mode "${u_cfg}/${f}" 600
  done
  st_mode "${u_state}/worker/provider.env" 600
  st_mode "${u_cfg}/kata.toml" 644

  # Symlink collision: the link is replaced by a regular file, its target untouched.
  [[ ! -L "${u_bin}/kata-control" && -f "${u_bin}/kata-control" ]] \
    || st_fail "symlinked ${u_bin}/kata-control was not replaced by a regular file"
  cmp -s "${mock_bin}/kata-control" "${tmp_root}/kata-control.orig" \
    || st_fail "installing over a symlink modified the build binary it pointed at"

  # Custom paths are rewritten into the units; no unit names %S/kata.
  for f in kata-control kata-effects kata-gateway kata-worker; do
    st_refuse_line "${u_units}/${f}.service" '%S/kata|%h/\.local/share/kata|%E/kata|%h/\.local/bin'
    st_refuse_line "${SCRIPT_DIR}/systemd/user/${f}.service" '%S/kata'
  done
  st_expect_line "${u_units}/kata-control.service" "^WorkingDirectory=${u_state}/control$"
  st_expect_line "${u_units}/kata-control.service" "^ExecStart=${u_bin}/kata-control serve --config ${u_cfg}/kata.toml$"
  st_expect_line "${u_units}/kata-worker.service" "^EnvironmentFile=-${u_state}/worker/provider.env$"

  # Co-located gateway: control.env names it and shares its control token.
  local tok_gw tok_ctl
  tok_gw="$(read_existing_env "${u_cfg}/gateway.env" KATA_GATEWAY_CONTROL_TOKEN)"
  tok_ctl="$(read_existing_env "${u_cfg}/control.env" KATA_GATEWAY_CONTROL_TOKEN)"
  [[ -n "$tok_gw" && "$tok_gw" == "$tok_ctl" ]] || st_fail "control.env and gateway.env disagree on KATA_GATEWAY_CONTROL_TOKEN"
  st_expect_line "${u_cfg}/control.env" "^KATA_CONTROL_IDENTITY_DIR=${u_state}/control/identity$"
  st_expect_line "${u_cfg}/control.env" '^KATA_GATEWAY_URL=http://127\.0\.0\.1:8460$'
  st_expect_line "${u_cfg}/control.env" "^KATA_EFFECTS_SOCKET=${u_run}/effects.sock$"
  st_expect_line "${u_cfg}/gateway.env" "^KATA_GATEWAY_DB=${u_state}/gateway/data/gateway.db$"
  st_expect_line "${u_cfg}/gateway.env" "^KATA_GATEWAY_IDENTITY_DIR=${u_state}/gateway/identity$"
  st_expect_line "${u_cfg}/worker.env" "^KATA_STATE_DIR=${u_state}/worker/data$"
  st_expect_line "${u_cfg}/worker.env" "^KATA_NODE_IDENTITY_DIR=${u_state}/worker/identity$"

  # Deterministic PATH in every daemon env that shells out.
  for f in control.env effects.env worker.env; do
    st_expect_line "${u_cfg}/${f}" "^PATH=${u_bin}:.*/nix/var/nix/profiles/default/bin:.*/usr/bin"
  done

  # Static musl toolhost and harness preferred over the BIN_DIR ones, in the bin dir and the provider entry.
  grep -q 'musl-kata-toolhost' "${u_bin}/kata-toolhost" || st_fail "kata-toolhost was not taken from --musl-bin-dir"
  grep -q 'musl-kata-toolhost' "${u_state}/worker/providers/mock-entry/toolhost/kata-toolhost" \
    || st_fail "provider entry lacks the musl toolhost/kata-toolhost"
  grep -q 'musl-kata-harness' "${u_bin}/kata-harness" || st_fail "kata-harness was not taken from --musl-bin-dir"
  grep -q 'musl-kata-harness' "${u_state}/worker/providers/mock-entry/toolhost/kata-harness" \
    || st_fail "provider entry lacks the musl toolhost/kata-harness"
  st_expect_line "${u_state}/worker/provider.env" '^KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS=mock-provider-address$'
  st_expect_line "${u_cfg}/worker.env" '^KATA_EXTERNAL_EXECUTION_PROVIDER=youki$'

  st_refuse_line "${u_cfg}/worker.env" '(OPENAI_API_KEY|ANTHROPIC_API_KEY|KATA_GATEWAY_CONTROL_TOKEN|KATA_R2_SECRET_ACCESS_KEY)'
  st_expect_line "${u_cfg}/effects.env" '^KATA_EFFECTS_REPOS=demo='
  st_expect_line "${u_cfg}/effects.env" '^KATA_EFFECTS_CONTROL_PUBKEYS=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa$'

  # 2. Idempotent re-run keeps tokens and operator-added keys; worker.env
  #    still sheds any secret an operator put there.
  printf 'ANTHROPIC_API_KEY=sk-selftest\n' >> "${u_cfg}/gateway.env"
  printf 'KATA_STDLIB_DIR=/opt/kata/std\nKATA_R2_BUCKET=selftest-bucket\n' >> "${u_cfg}/control.env"
  printf 'KATA_EFFECTS_COMMIT_NAME=Self Test\n' >> "${u_cfg}/effects.env"
  printf 'OPENAI_API_KEY=sk-leak\n' >> "${u_cfg}/worker.env"
  bash "$0" "${user_args[@]}" 2>/dev/null
  [[ "$(read_existing_env "${u_cfg}/gateway.env" KATA_GATEWAY_CONTROL_TOKEN)" == "$tok_gw" ]] \
    || st_fail "re-run rotated existing KATA_GATEWAY_CONTROL_TOKEN"
  st_expect_line "${u_cfg}/gateway.env" '^ANTHROPIC_API_KEY=sk-selftest$'
  st_expect_line "${u_cfg}/control.env" '^KATA_STDLIB_DIR=/opt/kata/std$'
  st_expect_line "${u_cfg}/control.env" '^KATA_R2_BUCKET=selftest-bucket$'
  st_expect_line "${u_cfg}/effects.env" '^KATA_EFFECTS_COMMIT_NAME=Self Test$'
  st_refuse_line "${u_cfg}/worker.env" 'OPENAI_API_KEY'
  [[ "$(grep -c '^PATH=' "${u_cfg}/control.env")" == "1" ]] || st_fail "re-run duplicated PATH in control.env"
  for f in control.env worker.env effects.env gateway.env; do
    st_mode "${u_cfg}/${f}" 600
  done

  # 3. Gateway / effects topologies for a control-only host.
  local t_root="${tmp_root}/topo"
  topo_install() {
    local name="$1"
    shift
    bash "$0" --mode user --role control --bin-dir "$mock_bin" \
      --install-bin-dir "${t_root}/${name}/bin" --config-dir "${t_root}/${name}/cfg" \
      --state-dir "${t_root}/${name}/state" --runtime-dir "${t_root}/${name}/run" \
      --unit-dir "${t_root}/${name}/units" "$@"
  }
  topo_install bare >/dev/null
  st_refuse_line "${t_root}/bare/cfg/control.env" '^KATA_GATEWAY_(URL|CONTROL_TOKEN)='
  st_refuse_line "${t_root}/bare/cfg/control.env" '^KATA_EFFECTS_SOCKET='

  printf 'cf-selftest-token\n' > "${tmp_root}/gw.token"
  topo_install cf --gateway-url https://gw.example.invalid \
    --gateway-control-token-file "${tmp_root}/gw.token" --effects-socket /run/fx/effects.sock >/dev/null
  st_expect_line "${t_root}/cf/cfg/control.env" '^KATA_GATEWAY_URL=https://gw\.example\.invalid$'
  st_expect_line "${t_root}/cf/cfg/control.env" '^KATA_GATEWAY_CONTROL_TOKEN=cf-selftest-token$'
  st_expect_line "${t_root}/cf/cfg/control.env" '^KATA_EFFECTS_SOCKET=/run/fx/effects.sock$'

  local cf_out
  cf_out="$(topo_install cfnotoken --gateway-url https://gw.example.invalid 2>&1)"
  st_expect_line "${t_root}/cfnotoken/cfg/control.env" '^KATA_GATEWAY_URL=https://gw\.example\.invalid$'
  st_refuse_line "${t_root}/cfnotoken/cfg/control.env" '^KATA_GATEWAY_CONTROL_TOKEN='
  [[ "$cf_out" == *"no gateway control token"* ]] || st_fail "missing Topology B token warning: $cf_out"

  # 4. Invalid --repo and --slots are refused before anything is written.
  local bad
  for bad in "noequals" "=/srv/repo" "name="; do
    if topo_install "badrepo" --role effects --repo "$bad" >/dev/null 2>&1; then
      st_fail "--repo '${bad}' was accepted"
    fi
  done
  [[ ! -e "${t_root}/badrepo" ]] || st_fail "refused --repo still wrote files"
  for bad in "0" "-1" "abc" "4294967296"; do
    if topo_install "badslots" --role worker --slots "$bad" >/dev/null 2>&1; then
      st_fail "--slots '${bad}' was accepted"
    fi
  done
  [[ ! -e "${t_root}/badslots" ]] || st_fail "refused --slots still wrote files"

  # 5. System mode, worker-only, microvm isolation, custom paths.
  local s_bin="${tmp_root}/sys/bin"
  local s_cfg="${tmp_root}/sys/etc"
  local s_state="${tmp_root}/sys/var"
  local s_units="${tmp_root}/sys/units"
  bash "$0" \
    --mode system --role worker --isolation microvm \
    --bin-dir "$mock_bin" --musl-bin-dir "$musl_bin" \
    --install-bin-dir "$s_bin" --config-dir "$s_cfg" --state-dir "$s_state" --unit-dir "$s_units" \
    --control-url "ws://10.0.0.10:8440" --content-plane-url "http://10.0.0.10:8450" >/dev/null

  [[ -e "${s_units}/kata-capsules.slice" ]] || st_fail "system worker missing kata-capsules.slice"
  [[ -e "${s_units}/kata-worker.service" ]] || st_fail "system worker missing kata-worker.service"
  [[ ! -e "${s_units}/kata-control.service" ]] || st_fail "worker-only install must not install kata-control.service"
  st_expect_line "${s_cfg}/worker.env" '^KATA_CONTROL_URL=ws://10\.0\.0\.10:8440$'
  st_expect_line "${s_cfg}/worker.env" '^KATA_ISOLATION_CLASS=microvm$'
  st_refuse_line "${s_cfg}/worker.env" '^KATA_EXTERNAL_EXECUTION_PROVIDER=youki$'
  st_expect_line "${s_cfg}/worker.env" "^KATA_FIRECRACKER_INIT_BIN=${s_bin}/kata-vm-init$"
  st_expect_line "${s_cfg}/worker.env" "^KATA_FIRECRACKER_HARNESS_BIN=${s_bin}/kata-harness$"
  grep -q 'musl-kata-vm-init' "${s_bin}/kata-vm-init" || st_fail "kata-vm-init was not taken from --musl-bin-dir"
  grep -q 'musl-kata-harness' "${s_bin}/kata-harness" || st_fail "kata-harness was not taken from --musl-bin-dir"
  [[ -x "${s_bin}/kata-provider-firecracker" ]] || st_fail "microvm worker missing kata-provider-firecracker"
  st_expect_line "${s_units}/kata-worker.service" "^ExecStart=${s_bin}/kata-worker connect$"
  st_expect_line "${s_units}/kata-worker.service" "^EnvironmentFile=-${s_cfg}/worker.env$"
  st_expect_line "${s_units}/kata-worker.service" "^EnvironmentFile=-${s_state}/kata-node/provider.env$"

  # 6. A dynamically linked toolhost is refused when the host can tell.
  if command -v readelf >/dev/null 2>&1 && is_dynamic_elf "$(command -v bash)"; then
    local d_src="${tmp_root}/dyn-bin"
    mkdir -p "$d_src"
    cp "${mock_bin}/kata-worker" "${d_src}/kata-worker"
    cp "$(command -v bash)" "${d_src}/kata-toolhost"
    local dyn_out
    dyn_out="$(bash "$0" --mode user --role worker --bin-dir "$d_src" \
      --musl-bin-dir "${tmp_root}/absent" \
      --install-bin-dir "${tmp_root}/dyn/bin" --config-dir "${tmp_root}/dyn/cfg" \
      --state-dir "${tmp_root}/dyn/state" --unit-dir "${tmp_root}/dyn/units" 2>&1)"
    [[ ! -e "${tmp_root}/dyn/bin/kata-toolhost" ]] || st_fail "dynamically linked kata-toolhost was installed"
    [[ "$dyn_out" == *"$MUSL_BUILD_HINT"* ]] || st_fail "dynamic toolhost warning lacks the musl build hint: $dyn_out"
  fi

  # 7. Validate systemd unit syntax and ordering (user + system) when available.
  if command -v systemd-analyze >/dev/null 2>&1; then
    local verify_out unit_dir_to_check
    for unit_dir_to_check in "$u_units" "${SCRIPT_DIR}/systemd/user" "${SCRIPT_DIR}/systemd/system"; do
      verify_out="$(systemd-analyze verify \
        "${unit_dir_to_check}/kata-capsules.slice" \
        "${unit_dir_to_check}/kata-control.service" \
        "${unit_dir_to_check}/kata-effects.service" \
        "${unit_dir_to_check}/kata-gateway.service" \
        "${unit_dir_to_check}/kata-worker.service" 2>&1)" || true
      if printf '%s\n' "$verify_out" | grep -Eiq '(unknown key|invalid|failed to parse|syntax error|ordering cycle)'; then
        st_fail "systemd-analyze verify reported errors in ${unit_dir_to_check}: ${verify_out}"
      fi
    done
  fi

  log "self-test PASSED (user mode, path rewriting, gateway topologies, symlink replacement, PATH, re-run preservation, musl toolhost, microvm, --repo refusal, permissions, unit syntax)"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="${2:?missing value for --mode}"; shift 2 ;;
    --role) ROLES+=("${2:?missing value for --role}"); shift 2 ;;
    --repo) REPOS+=("${2:?missing value for --repo}"); shift 2 ;;
    --isolation) ISOLATION="${2:?missing value for --isolation}"; shift 2 ;;
    --bin-dir) BIN_DIR="${2:?missing value for --bin-dir}"; shift 2 ;;
    --musl-bin-dir) MUSL_BIN_DIR="${2:?missing value for --musl-bin-dir}"; shift 2 ;;
    --install-bin-dir) INSTALL_BIN_DIR="${2:?missing value for --install-bin-dir}"; shift 2 ;;
    --config-dir) CONFIG_DIR="${2:?missing value for --config-dir}"; shift 2 ;;
    --state-dir) STATE_DIR="${2:?missing value for --state-dir}"; shift 2 ;;
    --runtime-dir) RUNTIME_DIR="${2:?missing value for --runtime-dir}"; shift 2 ;;
    --unit-dir) UNIT_DIR="${2:?missing value for --unit-dir}"; shift 2 ;;
    --stdlib-dir) STDLIB_DIR="${2:?missing value for --stdlib-dir}"; shift 2 ;;
    --api-bind) API_BIND="${2:?missing value for --api-bind}"; shift 2 ;;
    --node-session-bind) NODE_SESSION_BIND="${2:?missing value for --node-session-bind}"; shift 2 ;;
    --content-plane-bind) CONTENT_PLANE_BIND="${2:?missing value for --content-plane-bind}"; shift 2 ;;
    --gateway-bind) GATEWAY_BIND="${2:?missing value for --gateway-bind}"; shift 2 ;;
    --control-url) CONTROL_URL="${2:?missing value for --control-url}"; shift 2 ;;
    --content-plane-url) CONTENT_PLANE_URL="${2:?missing value for --content-plane-url}"; shift 2 ;;
    --gateway-url) GATEWAY_URL="${2:?missing value for --gateway-url}"; GATEWAY_URL_EXPLICIT="1"; shift 2 ;;
    --gateway-control-token-file)
      GATEWAY_CONTROL_TOKEN_FILE="${2:?missing value for --gateway-control-token-file}"; shift 2 ;;
    --effects-socket) EFFECTS_SOCKET="${2:?missing value for --effects-socket}"; EFFECTS_SOCKET_EXPLICIT="1"; shift 2 ;;
    --slots) NODE_SLOTS="${2:?missing value for --slots}"; NODE_SLOTS_EXPLICIT="1"; shift 2 ;;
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

case "$ISOLATION" in
  oci|microvm) ;;
  *) die "invalid --isolation '$ISOLATION': expected 'oci' or 'microvm'" ;;
esac

if ! [[ "$NODE_SLOTS" =~ ^[1-9][0-9]*$ ]] || (( ${#NODE_SLOTS} > 10 || NODE_SLOTS > 4294967295 )); then
  die "invalid --slots '${NODE_SLOTS}': expected an integer in 1..=4294967295"
fi

if [[ ${#ROLES[@]} -eq 0 ]]; then
  ROLES=("all")
fi
for r in "${ROLES[@]}"; do
  case "$r" in
    all|control|worker|effects|gateway) ;;
    *) die "invalid --role '$r': expected all|control|worker|effects|gateway" ;;
  esac
done

for repo in "${REPOS[@]}"; do
  [[ "$repo" =~ ^[^=]+=.+$ ]] || die "invalid --repo '${repo}': expected NAME=PATH with a non-empty name and path"
done

if [[ -n "$STDLIB_DIR" && "$MODE" == "system" && "$STDLIB_DIR" == /home/* ]]; then
  die "--stdlib-dir '${STDLIB_DIR}' is under /home, which the system kata-control unit hides (ProtectHome=yes); install the stdlib under /usr/local/share or /opt"
fi

if [[ -z "$BIN_DIR" ]]; then
  if [[ -x "${REPO_ROOT}/target/release/kata-control" || -x "${REPO_ROOT}/target/release/kata-worker" ]]; then
    BIN_DIR="${REPO_ROOT}/target/release"
  elif [[ -x "${REPO_ROOT}/target/debug/kata-control" || -x "${REPO_ROOT}/target/debug/kata-worker" ]]; then
    BIN_DIR="${REPO_ROOT}/target/debug"
  else
    die "could not locate built kata binaries; pass --bin-dir <PATH> or run cargo build --release"
  fi
fi

if [[ -z "$MUSL_BIN_DIR" ]]; then
  case "$(basename "$BIN_DIR")" in
    release|debug)
      if [[ -d "${REPO_ROOT}/target/${MUSL_TARGET}/$(basename "$BIN_DIR")" ]]; then
        MUSL_BIN_DIR="${REPO_ROOT}/target/${MUSL_TARGET}/$(basename "$BIN_DIR")"
      fi
      ;;
  esac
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
CONTROL_DATA_DIR="${CONTROL_STATE_DIR}/data"
CONTROL_IDENTITY_DIR="${CONTROL_STATE_DIR}/identity"
WORKER_DATA_DIR="${WORKER_STATE_DIR}/data"
WORKER_IDENTITY_DIR="${WORKER_STATE_DIR}/identity"
GATEWAY_DATA_DIR="${GATEWAY_STATE_DIR}/data"
GATEWAY_IDENTITY_DIR="${GATEWAY_STATE_DIR}/identity"

: "${CONTROL_URL:=ws://${NODE_SESSION_BIND}}"
: "${CONTENT_PLANE_URL:=http://${CONTENT_PLANE_BIND}}"
: "${EFFECTS_SOCKET:=${RUNTIME_DIR}/effects.sock}"
if has_role gateway && [[ "$GATEWAY_URL_EXPLICIT" != "1" ]]; then
  GATEWAY_URL="http://${GATEWAY_BIND}"
fi
SERVICE_PATH="$(service_path)"

# 1. Install binaries for selected roles
BINS_TO_INSTALL=("kata")
if has_role control; then BINS_TO_INSTALL+=("kata-control"); fi
if has_role worker; then BINS_TO_INSTALL+=("kata-worker"); fi
if has_role effects; then BINS_TO_INSTALL+=("kata-effects"); fi
if has_role gateway; then BINS_TO_INSTALL+=("kata-gateway"); fi
if has_role worker && [[ "$ISOLATION" == "microvm" ]]; then
  BINS_TO_INSTALL+=("kata-provider-firecracker")
fi

if [[ "$DRY_RUN" != "1" ]]; then
  mkdir -p "$INSTALL_BIN_DIR" "$CONFIG_DIR" "$UNIT_DIR"
fi

INSTALLED_BINS=()
for bin_name in "${BINS_TO_INSTALL[@]}"; do
  src="${BIN_DIR}/${bin_name}"
  if [[ ! -x "$src" ]]; then
    if [[ "$bin_name" == "kata" || "$bin_name" == "kata-provider-firecracker" ]]; then
      warn "optional binary not found at ${src}, skipping"
      continue
    fi
    die "required binary not found or not executable: ${src}"
  fi
  install_bin "$src" "${INSTALL_BIN_DIR}/${bin_name}"
  INSTALLED_BINS+=("$bin_name")
done

# Static musl binaries that run inside capsules / microVM guests.
TOOLHOST_SRC=""
HARNESS_SRC=""
VM_INIT_SRC=""
if has_role worker; then
  if TOOLHOST_SRC="$(resolve_static_bin kata-toolhost)"; then
    install_bin "$TOOLHOST_SRC" "${INSTALL_BIN_DIR}/kata-toolhost"
    INSTALLED_BINS+=("kata-toolhost")
  fi
  if HARNESS_SRC="$(resolve_static_bin kata-harness)"; then
    install_bin "$HARNESS_SRC" "${INSTALL_BIN_DIR}/kata-harness"
    INSTALLED_BINS+=("kata-harness")
  fi
  if [[ "$ISOLATION" == "microvm" ]] && VM_INIT_SRC="$(resolve_static_bin kata-vm-init)"; then
    install_bin "$VM_INIT_SRC" "${INSTALL_BIN_DIR}/kata-vm-init"
    INSTALLED_BINS+=("kata-vm-init")
  fi
fi

bin_installed() {
  local want="$1" b
  for b in "${INSTALLED_BINS[@]}"; do
    [[ "$b" != "$want" ]] || return 0
  done
  return 1
}

# 2. Preserve or generate shared bearer tokens (0600, never rotated on re-run)
CONTENT_PLANE_TOKEN="$(read_existing_env "${CONFIG_DIR}/control.env" KATA_CONTENT_PLANE_TOKEN)"
if [[ -z "$CONTENT_PLANE_TOKEN" ]]; then
  CONTENT_PLANE_TOKEN="$(read_existing_env "${CONFIG_DIR}/worker.env" KATA_CONTENT_PLANE_TOKEN)"
fi
if [[ -z "$CONTENT_PLANE_TOKEN" ]]; then
  CONTENT_PLANE_TOKEN="$(gen_token)"
fi

# The gateway control token is shared by kata-control and the gateway it calls.
# A co-located gateway's token is preserved or minted here; a remote gateway
# (Topology B) already owns one, so it is only ever looked up — a random token
# minted here could never match it.
GATEWAY_CONTROL_TOKEN=""
if [[ -n "$GATEWAY_CONTROL_TOKEN_FILE" ]]; then
  [[ -r "$GATEWAY_CONTROL_TOKEN_FILE" ]] || die "--gateway-control-token-file ${GATEWAY_CONTROL_TOKEN_FILE} is not readable"
  GATEWAY_CONTROL_TOKEN="$(tr -d ' \r\n' < "$GATEWAY_CONTROL_TOKEN_FILE")"
  [[ -n "$GATEWAY_CONTROL_TOKEN" ]] || die "--gateway-control-token-file ${GATEWAY_CONTROL_TOKEN_FILE} is empty"
fi
if has_role gateway; then
  : "${GATEWAY_CONTROL_TOKEN:=$(read_existing_env "${CONFIG_DIR}/gateway.env" KATA_GATEWAY_CONTROL_TOKEN)}"
  : "${GATEWAY_CONTROL_TOKEN:=$(read_existing_env "${CONFIG_DIR}/control.env" KATA_GATEWAY_CONTROL_TOKEN)}"
  : "${GATEWAY_CONTROL_TOKEN:=$(gen_token)}"
elif has_role control && [[ "$GATEWAY_URL_EXPLICIT" == "1" ]]; then
  : "${GATEWAY_CONTROL_TOKEN:=$(read_existing_env "${CONFIG_DIR}/control.env" KATA_GATEWAY_CONTROL_TOKEN)}"
  : "${GATEWAY_CONTROL_TOKEN:=${KATA_GATEWAY_CONTROL_TOKEN:-}}"
  if [[ -z "$GATEWAY_CONTROL_TOKEN" && -r "${CONFIG_DIR}/gateway-control.token" ]]; then
    GATEWAY_CONTROL_TOKEN="$(tr -d ' \r\n' < "${CONFIG_DIR}/gateway-control.token")"
  fi
  if [[ -z "$GATEWAY_CONTROL_TOKEN" ]]; then
    warn "no gateway control token for ${GATEWAY_URL}: control.env omits KATA_GATEWAY_CONTROL_TOKEN." \
      "Pass --gateway-control-token-file, export KATA_GATEWAY_CONTROL_TOKEN, or write" \
      "${CONFIG_DIR}/gateway-control.token with the token your gateway was deployed with, then re-run."
  fi
fi

# 3. Control-plane Ed25519 identity keypair + kata.toml + control.env
CONTROL_PUBKEY_HEX=""
if has_role control; then
  if [[ "$DRY_RUN" != "1" ]]; then
    mkdir -p "$CONTROL_STATE_DIR" "$CONTROL_DATA_DIR" "$CONTROL_IDENTITY_DIR"
    chmod 0700 "$CONTROL_STATE_DIR" "$CONTROL_DATA_DIR" "$CONTROL_IDENTITY_DIR"
    if [[ ! -f "${CONTROL_IDENTITY_DIR}/control.ed25519.key" ]]; then
      CONTROL_PUBKEY_HEX="$("${INSTALL_BIN_DIR}/kata-control" keygen --out-dir "$CONTROL_IDENTITY_DIR")"
    else
      CONTROL_PUBKEY_HEX="$(tr -d ' \r\n' < "${CONTROL_IDENTITY_DIR}/control.ed25519.pub" || true)"
    fi
  else
    log "DRY-RUN keygen in ${CONTROL_IDENTITY_DIR}"
  fi

  if [[ ! -f "${CONFIG_DIR}/kata.toml" ]]; then
    CONFIG_TOML="$(cat <<EOF
[node]
id = "kata-control-$(hostname -s 2>/dev/null || echo linux)"
data_dir = "${CONTROL_DATA_DIR}"
identity_dir = "${CONTROL_IDENTITY_DIR}"

[workers]
dispatch_deadline_ms = 30000
heartbeat_interval_ms = 2000
heartbeat_grace_ms = 6000
max_workers = 8

[api]
bind = "${API_BIND}"

[api.auth]
type = "disabled"

[agents.shell]
EOF
)"
    # kata.toml holds no secrets (they live in the 0600 env files), and the
    # system unit's User=kata-control must be able to read it.
    write_file "${CONFIG_DIR}/kata.toml" 0644 "${CONFIG_TOML}"$'\n'
  fi

  CONTROL_ENV="$(cat <<EOF
PATH=${SERVICE_PATH}
KATA_CONTROL_IDENTITY_DIR=${CONTROL_IDENTITY_DIR}
KATA_NODE_SESSION_LISTEN=${NODE_SESSION_BIND}
KATA_CONTENT_PLANE_LISTEN=${CONTENT_PLANE_BIND}
KATA_CONTENT_PLANE_TOKEN=${CONTENT_PLANE_TOKEN}
EOF
)"
  if has_role effects || [[ "$EFFECTS_SOCKET_EXPLICIT" == "1" ]]; then
    CONTROL_ENV+=$'\n'"KATA_EFFECTS_SOCKET=${EFFECTS_SOCKET}"
  fi
  if has_role gateway || [[ "$GATEWAY_URL_EXPLICIT" == "1" ]]; then
    CONTROL_ENV+=$'\n'"KATA_GATEWAY_URL=${GATEWAY_URL}"
    if [[ -n "$GATEWAY_CONTROL_TOKEN" ]]; then
      CONTROL_ENV+=$'\n'"KATA_GATEWAY_CONTROL_TOKEN=${GATEWAY_CONTROL_TOKEN}"
    fi
  fi
  if [[ -n "$STDLIB_DIR" ]]; then
    CONTROL_ENV+=$'\n'"KATA_STDLIB_DIR=${STDLIB_DIR}"
  fi
  write_env "${CONFIG_DIR}/control.env" 0 "$CONTROL_ENV" \
    PATH KATA_CONTROL_IDENTITY_DIR KATA_NODE_SESSION_LISTEN KATA_CONTENT_PLANE_LISTEN \
    KATA_CONTENT_PLANE_TOKEN KATA_EFFECTS_SOCKET KATA_GATEWAY_URL KATA_GATEWAY_CONTROL_TOKEN
fi

# 4. Effects worker env (dedicated VCS/forge plane)
if has_role effects; then
  if [[ "$DRY_RUN" != "1" ]]; then
    mkdir -p "$EFFECTS_STATE_DIR" "$(dirname "$EFFECTS_SOCKET")"
    chmod 0700 "$EFFECTS_STATE_DIR"
  fi
  REPOS_CSV=""
  if [[ ${#REPOS[@]} -gt 0 ]]; then
    REPOS_CSV="$(IFS=,; printf '%s' "${REPOS[*]}")"
  fi
  if [[ -z "$CONTROL_PUBKEY_HEX" && -f "${CONTROL_IDENTITY_DIR}/control.ed25519.pub" ]]; then
    CONTROL_PUBKEY_HEX="$(tr -d ' \r\n' < "${CONTROL_IDENTITY_DIR}/control.ed25519.pub")"
  fi
  EFFECTS_ENV="$(cat <<EOF
PATH=${SERVICE_PATH}
KATA_EFFECTS_SOCKET=${EFFECTS_SOCKET}
KATA_EFFECTS_IDLE_TIMEOUT_SECS=0
EOF
)"
  # Without --repo a re-run keeps the existing KATA_EFFECTS_REPOS (not owned below).
  if [[ -n "$REPOS_CSV" ]]; then
    EFFECTS_ENV+=$'\n'"KATA_EFFECTS_REPOS=${REPOS_CSV}"
  fi
  if [[ -n "$CONTROL_PUBKEY_HEX" ]]; then
    EFFECTS_ENV+=$'\n'"KATA_EFFECTS_CONTROL_PUBKEYS=${CONTROL_PUBKEY_HEX}"
  fi
  write_env "${CONFIG_DIR}/effects.env" 0 "$EFFECTS_ENV" \
    PATH KATA_EFFECTS_SOCKET KATA_EFFECTS_IDLE_TIMEOUT_SECS
fi

# 5. Model Gateway env (holds provider keys, isolated from execution workers)
if has_role gateway; then
  if [[ "$DRY_RUN" != "1" ]]; then
    mkdir -p "$GATEWAY_STATE_DIR" "$GATEWAY_DATA_DIR" "$GATEWAY_IDENTITY_DIR"
    chmod 0700 "$GATEWAY_STATE_DIR" "$GATEWAY_DATA_DIR" "$GATEWAY_IDENTITY_DIR"
  fi
  GATEWAY_ENV="$(cat <<EOF
KATA_GATEWAY_LISTEN=${GATEWAY_BIND}
KATA_GATEWAY_DB=${GATEWAY_DATA_DIR}/gateway.db
KATA_GATEWAY_IDENTITY_DIR=${GATEWAY_IDENTITY_DIR}
KATA_GATEWAY_CONTROL_TOKEN=${GATEWAY_CONTROL_TOKEN}
EOF
)"
  # Upstream base URLs default once; an operator's override (e.g. a Cloudflare
  # AI Gateway endpoint) is preserved by write_env.
  if [[ -z "$(read_existing_env "${CONFIG_DIR}/gateway.env" KATA_OPENAI_BASE_URL)" ]]; then
    GATEWAY_ENV+=$'\n'"KATA_OPENAI_BASE_URL=https://api.openai.com"
  fi
  if [[ -z "$(read_existing_env "${CONFIG_DIR}/gateway.env" KATA_ANTHROPIC_BASE_URL)" ]]; then
    GATEWAY_ENV+=$'\n'"KATA_ANTHROPIC_BASE_URL=https://api.anthropic.com"
  fi
  write_env "${CONFIG_DIR}/gateway.env" 0 "$GATEWAY_ENV" \
    KATA_GATEWAY_LISTEN KATA_GATEWAY_DB KATA_GATEWAY_IDENTITY_DIR KATA_GATEWAY_CONTROL_TOKEN
fi

# 6. Execution node (kata-worker) env — ZERO provider/forge/R2 secrets
if has_role worker; then
  if [[ "$DRY_RUN" != "1" ]]; then
    mkdir -p "$WORKER_STATE_DIR" "$WORKER_DATA_DIR" "$WORKER_IDENTITY_DIR"
    chmod 0700 "$WORKER_STATE_DIR" "$WORKER_DATA_DIR" "$WORKER_IDENTITY_DIR"
  fi
  WORKER_CONTROL_PUBKEY="${WORKER_STATE_DIR}/control.ed25519.pub"
  if [[ "$DRY_RUN" != "1" && -f "${CONTROL_IDENTITY_DIR}/control.ed25519.pub" && ! -f "$WORKER_CONTROL_PUBKEY" ]]; then
    install -m 0644 "${CONTROL_IDENTITY_DIR}/control.ed25519.pub" "$WORKER_CONTROL_PUBKEY"
  fi
  if [[ "$NODE_SLOTS_EXPLICIT" != "1" ]]; then
    existing_slots="$(read_existing_env "${CONFIG_DIR}/worker.env" KATA_NODE_SLOTS)"
    if [[ "$existing_slots" =~ ^[1-9][0-9]*$ ]]; then
      NODE_SLOTS="$existing_slots"
    fi
  fi
  WORKER_ENV="$(cat <<EOF
PATH=${SERVICE_PATH}
KATA_STATE_DIR=${WORKER_DATA_DIR}
KATA_NODE_IDENTITY_DIR=${WORKER_IDENTITY_DIR}
KATA_CONTROL_URL=${CONTROL_URL}
KATA_CONTROL_PUBKEY=${WORKER_CONTROL_PUBKEY}
KATA_NODE_SLOTS=${NODE_SLOTS}
KATA_CONTENT_PLANE_URL=${CONTENT_PLANE_URL}
KATA_CONTENT_PLANE_TOKEN=${CONTENT_PLANE_TOKEN}
EOF
)"
  if [[ "$ISOLATION" == "oci" ]]; then
    WORKER_ENV+=$'\n'"KATA_EXTERNAL_PROVIDER_STORE=${WORKER_STATE_DIR}/providers"
    WORKER_ENV+=$'\n'"KATA_EXTERNAL_EXECUTION_PROVIDER=youki"
  else
    WORKER_ENV+=$'\n'"KATA_ISOLATION_CLASS=microvm"
    if bin_installed kata-provider-firecracker; then
      WORKER_ENV+=$'\n'"KATA_FIRECRACKER_PROVIDER_BIN=${INSTALL_BIN_DIR}/kata-provider-firecracker"
    fi
    if bin_installed kata-vm-init; then
      WORKER_ENV+=$'\n'"KATA_FIRECRACKER_INIT_BIN=${INSTALL_BIN_DIR}/kata-vm-init"
    fi
    if bin_installed kata-toolhost; then
      WORKER_ENV+=$'\n'"KATA_FIRECRACKER_TOOLHOST_BIN=${INSTALL_BIN_DIR}/kata-toolhost"
    fi
    if bin_installed kata-harness; then
      WORKER_ENV+=$'\n'"KATA_FIRECRACKER_HARNESS_BIN=${INSTALL_BIN_DIR}/kata-harness"
    fi
  fi
  write_env "${CONFIG_DIR}/worker.env" 1 "$WORKER_ENV" \
    PATH KATA_STATE_DIR KATA_NODE_IDENTITY_DIR KATA_CONTROL_URL KATA_CONTROL_PUBKEY KATA_NODE_SLOTS \
    KATA_CONTENT_PLANE_URL KATA_CONTENT_PLANE_TOKEN KATA_EXTERNAL_PROVIDER_STORE \
    KATA_EXTERNAL_EXECUTION_PROVIDER KATA_ISOLATION_CLASS KATA_FIRECRACKER_PROVIDER_BIN \
    KATA_FIRECRACKER_INIT_BIN KATA_FIRECRACKER_TOOLHOST_BIN KATA_FIRECRACKER_HARNESS_BIN

  # Provision the rootless youki provider into the node's by-hash store and
  # route the worker to its content address through provider.env (0600).
  if [[ "$ISOLATION" == "oci" ]]; then
    if [[ -x "${BIN_DIR}/kata-provider-youki" && -x "${BIN_DIR}/kata-oci-hook" ]]; then
      if [[ "$DRY_RUN" == "1" ]]; then
        log "DRY-RUN provision youki provider into ${WORKER_STATE_DIR}/providers"
      else
        stage="$(mktemp -d "${WORKER_STATE_DIR}/.provider-stage-XXXXXX")"
        cp -L "${BIN_DIR}/kata-provider-youki" "${BIN_DIR}/kata-oci-hook" "$stage/"
        if [[ -n "$TOOLHOST_SRC" || -n "$HARNESS_SRC" ]]; then
          mkdir -p "$stage/toolhost"
          if [[ -n "$TOOLHOST_SRC" ]]; then
            cp -L "$TOOLHOST_SRC" "$stage/toolhost/kata-toolhost"
          fi
          if [[ -n "$HARNESS_SRC" ]]; then
            cp -L "$HARNESS_SRC" "$stage/toolhost/kata-harness"
          fi
        fi
        chmod -R u+rwX,go-w "$stage"
        if ! provider_out="$(KATA_EXTERNAL_PROVIDER_STORE="${WORKER_STATE_DIR}/providers" \
          "${INSTALL_BIN_DIR}/kata-worker" sandbox install-external-provider --name youki "$stage")"; then
          rm -rf "$stage"
          die "kata-worker sandbox install-external-provider --name youki failed"
        fi
        rm -rf "$stage"
        provider_addr="$(printf '%s\n' "$provider_out" | sed -n 's/^export KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS=//p')"
        [[ -n "$provider_addr" ]] || die "install-external-provider printed no provider address:"$'\n'"${provider_out}"
        write_file "${WORKER_STATE_DIR}/provider.env" 0600 \
          "KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS=${provider_addr}"$'\n'
      fi
    else
      warn "kata-provider-youki / kata-oci-hook not in ${BIN_DIR}; provision the provider with" \
        "kata-worker sandbox install-external-provider --name youki <provider-dir>"
    fi
  fi

  # Sync the co-located control plane's granted slot ceiling in admission.db
  # when `--slots N` was explicitly requested and this worker is already
  # enrolled, so routine upgrades without `--slots` never clobber live
  # `kata-control node set-slots` adjustments.
  if [[ "$NODE_SLOTS_EXPLICIT" == "1" ]] && has_role control && [[ -f "${CONTROL_IDENTITY_DIR}/admission.db" && -f "${WORKER_IDENTITY_DIR}/node.ed25519.pub" ]]; then
    worker_pubkey="$(tr -d ' \r\n' < "${WORKER_IDENTITY_DIR}/node.ed25519.pub")"
    if [[ -n "$worker_pubkey" ]]; then
      if [[ "$DRY_RUN" == "1" ]]; then
        log "DRY-RUN sync admission.db slots=${NODE_SLOTS} for local worker pubkey ${worker_pubkey:0:12}..."
      else
        set_slots_cmd=("${INSTALL_BIN_DIR}/kata-control" node set-slots \
          --config "${CONFIG_DIR}/kata.toml" \
          --identity-dir "${CONTROL_IDENTITY_DIR}" \
          --pubkey "$worker_pubkey" \
          --slots "${NODE_SLOTS}")
        if [[ "$MODE" == "system" && "$(id -u)" == "0" ]]; then
          db_owner="$(stat -c '%U' "${CONTROL_IDENTITY_DIR}/admission.db" 2>/dev/null || true)"
          if [[ -n "$db_owner" && "$db_owner" != "root" && "$db_owner" != "UNKNOWN" ]]; then
            if command -v runuser >/dev/null 2>&1; then
              set_slots_cmd=(runuser -u "$db_owner" -- "${set_slots_cmd[@]}")
            elif command -v su >/dev/null 2>&1; then
              quoted_cmd=""
              printf -v quoted_cmd '%q ' "${set_slots_cmd[@]}"
              set_slots_cmd=(su -s /bin/sh "$db_owner" -c "$quoted_cmd")
            else
              die "cannot sync ${CONTROL_IDENTITY_DIR}/admission.db owned by ${db_owner}: neither runuser nor su is available"
            fi
          fi
        fi
        if set_slots_out="$("${set_slots_cmd[@]}" 2>&1)"; then
          log "Synced local worker slot grant in ${CONTROL_IDENTITY_DIR}/admission.db to slots=${NODE_SLOTS}"
        elif [[ "$set_slots_out" == *"unknown node key"* ]]; then
          warn "local worker key is not yet admitted in ${CONTROL_IDENTITY_DIR}/admission.db; enroll with: kata-control node token-create --config ${CONFIG_DIR}/kata.toml --identity-dir ${CONTROL_IDENTITY_DIR} --name <name> --slots ${NODE_SLOTS}"
        else
          die "failed to sync local worker slots in ${CONTROL_IDENTITY_DIR}/admission.db:"$'\n'"${set_slots_out}"
        fi
      fi
    fi
  elif [[ "$NODE_SLOTS_EXPLICIT" == "1" ]] && ! has_role control; then
    log "Note: update the control plane's slot ceiling for this node with: kata-control node set-slots --config <kata.toml> --name <node-name> --slots ${NODE_SLOTS}"
  fi
fi

# 7. Install systemd units for selected roles (rewriting custom paths)
install_unit() {
  local unit_name="$1"
  local src="${UNIT_SRC_DIR}/${unit_name}"
  local dst="${UNIT_DIR}/${unit_name}"
  [[ -f "$src" ]] || die "missing unit template: ${src}"
  if [[ "$DRY_RUN" == "1" ]]; then
    log "DRY-RUN install unit ${src} -> ${dst}"
    return 0
  fi
  write_file "$dst" 0644 "$(render_unit "$src")"$'\n'
}

# Dependency order: effects and gateway before the control plane that calls
# them, the control plane before the workers that connect to it.
INSTALLED_UNITS=()
if has_role effects; then
  install_unit "kata-effects.service"
  INSTALLED_UNITS+=("kata-effects.service")
fi
if has_role gateway; then
  install_unit "kata-gateway.service"
  INSTALLED_UNITS+=("kata-gateway.service")
fi
if has_role control; then
  install_unit "kata-control.service"
  INSTALLED_UNITS+=("kata-control.service")
fi
if has_role worker; then
  install_unit "kata-capsules.slice"
  install_unit "kata-worker.service"
  INSTALLED_UNITS+=("kata-worker.service")
fi

# 8. Optional service activation. `enable --now` is a no-op for a unit that is
# already active, so an upgrade would keep the old binaries and env files
# running; `restart` starts an inactive unit and restarts an active one, in the
# dependency order of INSTALLED_UNITS.
if [[ "$ENABLE_SERVICES" == "1" ]]; then
  SYSTEMCTL=(systemctl)
  if [[ "$MODE" == "user" ]]; then
    SYSTEMCTL+=(--user)
  fi
  if [[ "$DRY_RUN" == "1" ]]; then
    log "DRY-RUN ${SYSTEMCTL[*]} daemon-reload"
    log "DRY-RUN ${SYSTEMCTL[*]} enable ${INSTALLED_UNITS[*]}"
    log "DRY-RUN ${SYSTEMCTL[*]} restart ${INSTALLED_UNITS[*]}"
  else
    "${SYSTEMCTL[@]}" daemon-reload
    "${SYSTEMCTL[@]}" enable "${INSTALLED_UNITS[@]}"
    "${SYSTEMCTL[@]}" restart "${INSTALLED_UNITS[@]}"
  fi
fi

log "Installed kata (${MODE} mode, ${ISOLATION} isolation) roles=[${ROLES[*]}]"
log "  binaries: ${INSTALL_BIN_DIR}"
log "  config:   ${CONFIG_DIR}"
log "  state:    ${STATE_DIR}"
log "  units:    ${UNIT_DIR}"
