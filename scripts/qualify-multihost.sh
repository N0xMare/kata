#!/usr/bin/env bash
# ADR 0003 Stage R reproducible multi-host qualification harness.
#
# Exercises and proves all 7 live multi-host + Cloudflare R2 + Cloudflare
# GatewayDO + real-model criteria across three or four machines over Tailscale:
#   1. multihost_join_onboarding
#      Zero-config `kata-control node join-token` + `kata-worker join` over Tailscale.
#   2. multihost_three_node_r2_fanout
#      3-node parallel `shell_capture_stage` fan-out over zero-shared-FS Cloudflare R2 CAS.
#   3. multihost_heterogeneous_kvm_placement
#      Remote Firecracker KVM microVM placement with fail-closed OCI-only refusal.
#   4. multihost_control_restart_resume
#      Live `kata-control` SIGKILL + restart mid-stage with remote `Hello::Resume`.
#   5. multihost_cloudflare_gateway_anthropic_api
#      Live Cloudflare `GatewayDO` + Access Service Auth + remote Firecracker KVM
#      S4 in-capsule `/.kata/kata-harness` Anthropic API turn + persisted
#      `adopted_gateway_marks` + `SliceClose`/`SliceRevoke`.
#   6. multihost_local_gateway_oauth_subscriptions
#      Live `kata-gateway` (local or ephemeral remote `--gateway-host`) + zero-credential
#      remote OCI worker S4 in-capsule `/.kata/kata-harness` OAuth turn(s) + settled
#      `gateway.db` marks.
#   7. multihost_live_cockpit_telemetry
#      Live `GET /api/v1/executions/{id}/timeline` and `GET /api/v1/executions/{id}/diff`.
#
# Unreachable remote peer disposition (ADR 0003 item 6):
#   When a remote host does not answer SSH and `--strict-remote` /
#   `KATA_QUAL_REQUIRE_REMOTE=1` is unset, emits `SKIP[<cell>]: ...` and exits 0
#   (named SKIP, blocks no push while L1 single-host twins continue running).
#
# Credential & host safety:
#   - Never prints API keys, bearer tokens, Cloudflare Access secrets, R2 secrets,
#     or OAuth tokens to stdout or stderr.
#   - Uses ephemeral `/tmp/kata-qual-<run-id>/` on all hosts and ephemeral free ports;
#     never mutates `~/.local/share/kata/` or any existing host systemd service.
#   - With `--gateway-host`, stages an ephemeral `0600` copy of requested login file(s)
#     into a `0700` dir on the gateway host and leaves `~/.config/kata/logins/*` untouched.
#   - Teardown trap kills every ephemeral daemon under `/tmp/kata-qual-<run-id>`,
#     unseals and removes all `/tmp/kata-qual-<run-id>` directories across every host,
#     and deletes all run-created R2 objects.

set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Pinned Nix store paths (must match config/youki-pin.toml & config/firecracker-pin.toml).
PIN_YOUKI_STORE="/nix/store/dwi0lfqpz41vv8sap08c2ykdga1970nl-youki-seccomp-0.7.0"
PIN_FIRECRACKER_STORE="/nix/store/233pg2n3jqv5q9ycq39nb9ydprf199q5-firecracker-1.16.1"
PIN_EROFS_STORE="/nix/store/bhrnmwxdgs7i4w205jlcq9svsszrghi9-erofs-utils-1.9.4"
PIN_KERNEL_STORE="/nix/store/17nqxp5dpm89qcvj9xhhl4zwi5ka1x11-kata-firecracker-vmlinux-6.18.53"
PIN_BUSYBOX_STORE="/nix/store/qddzvnv6b0805nkvbqddbswddcfhx814-busybox-static-x86_64-unknown-linux-musl-1.37.0"
PIN_GETENT_STORE="/nix/store/shwr4cipfr4ypvi7vjr20y4k6ziyzkqy-getent-getent-netbsd-static-x86_64-unknown-linux-musl-9.2"

# Multi-host topology defaults (overridable via KATA_QUAL_* env vars).
KATA_QUAL_CONTROL_IP="${KATA_QUAL_CONTROL_IP:-100.114.225.41}"
KATA_QUAL_KVM_HOST="${KATA_QUAL_KVM_HOST:-tars3}"
KATA_QUAL_OCI_HOST="${KATA_QUAL_OCI_HOST:-tars0}"
KATA_QUAL_GATEWAY_HOST="${KATA_QUAL_GATEWAY_HOST:-}"
KATA_QUAL_GATEWAY_IP="${KATA_QUAL_GATEWAY_IP:-}"
KATA_QUAL_OAUTH_PROVIDERS="${KATA_QUAL_OAUTH_PROVIDERS:-}"
KATA_QUAL_R2_BUCKET="${KATA_QUAL_R2_BUCKET:-kata-e2e-cas}"
KATA_QUAL_R2_REGION="${KATA_QUAL_R2_REGION:-auto}"
KATA_QUAL_ANTHROPIC_MODEL="${KATA_QUAL_ANTHROPIC_MODEL:-claude-sonnet-5-5}"
KATA_QUAL_CLAUDE_OAUTH_MODEL="${KATA_QUAL_CLAUDE_OAUTH_MODEL:-claude-sonnet-5-5}"
KATA_QUAL_CHATGPT_OAUTH_MODEL="${KATA_QUAL_CHATGPT_OAUTH_MODEL:-gpt-6-luna}"
KATA_QUAL_REQUIRE_REMOTE="${KATA_QUAL_REQUIRE_REMOTE:-0}"

MODE="live"
SKIP_MODELS=0
RUN_ID="qual-$(date -u +%Y%m%dT%H%M%SZ)-$$"
BIN_DIR="${KATA_QUAL_BIN_DIR:-}"
MUSL_BIN_DIR="${KATA_QUAL_MUSL_BIN_DIR:-}"
ENV_FILE="${KATA_QUAL_ENV_FILE:-}"

# Runtime tracking for guaranteed cleanup.
WORK_ROOT=""
REMOTE_ROOT=""
LOCAL_PIDS=()
R2_CLEANUP_ENABLED=0
R2_PRE_KEYS_FILE=""
R2_ENDPOINT=""
R2_ACCESS_KEY_ID=""
R2_SECRET_ACCESS_KEY=""
CLOUDFLARE_ACCOUNT_ID=""
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=5 -o StrictHostKeyChecking=accept-new)

usage() {
    cat <<'EOF'
Usage: scripts/qualify-multihost.sh [OPTIONS]

Options:
  --dry-run               Validate local paths/topology and print the 7-cell plan (no SSH/spend)
  --self-test             Run hermetic CI self-tests (zero SSH, zero network, zero spend)
  --run-id <id>           Override ephemeral run identifier (default: qual-<utc>-<pid>)
  --bin-dir <dir>         Directory containing compiled kata release binaries
  --musl-bin-dir <dir>    Directory containing static musl kata-vm-init, kata-toolhost, and kata-harness
  --env-file <path>       Path to .env file holding R2/Cloudflare env vars
  --gateway-host <host>   Optional remote SSH host running ephemeral user-scoped kata-gateway (e.g. tars2)
  --gateway-ip <ip>       Optional Tailscale bind IP on --gateway-host (default: auto-detected via tailscale ip -4)
  --oauth-providers <csv> Comma-separated OAuth providers for criterion 6: chatgpt, claude (default: chatgpt with --gateway-host, else claude,chatgpt)
  --strict-remote         Fail non-zero instead of named SKIP when a remote host is unreachable
  --skip-models           Skip criteria 5 & 6 (live model turns) for zero-spend infra runs
  -h, --help              Show this help text

Environment variables:
  KATA_QUAL_CONTROL_IP            Control-plane bind/Tailscale IP (default: 100.114.225.41)
  KATA_QUAL_KVM_HOST              SSH host with /dev/kvm (default: tars3)
  KATA_QUAL_OCI_HOST              SSH host without /dev/kvm (default: tars0)
  KATA_QUAL_GATEWAY_HOST          Optional SSH host running ephemeral kata-gateway (default: local)
  KATA_QUAL_GATEWAY_IP            Optional bind IP on KATA_QUAL_GATEWAY_HOST (default: tailscale ip -4)
  KATA_QUAL_OAUTH_PROVIDERS       OAuth provider subset for criterion 6 (default: chatgpt when remote gateway, else claude,chatgpt)
  KATA_QUAL_R2_BUCKET             Cloudflare R2 CAS bucket (default: kata-e2e-cas)
  KATA_QUAL_ANTHROPIC_MODEL       Anthropic API model for criterion 5 (default: claude-sonnet-5-5)
  KATA_QUAL_CLAUDE_OAUTH_MODEL    Claude OAuth model for criterion 6 (default: claude-sonnet-5-5)
  KATA_QUAL_CHATGPT_OAUTH_MODEL   ChatGPT OAuth model for criterion 6 (default: gpt-6-luna)
  KATA_QUAL_REQUIRE_REMOTE        Set to 1 to treat unreachable peers as failure instead of named SKIP
EOF
}

log() {
    printf '[qualify-multihost %s] %s\n' "$(date -u +%H:%M:%SZ)" "$*"
}

die() {
    printf '[qualify-multihost ERROR] %s\n' "$*" >&2
    if [[ -n "${WORK_ROOT:-}" && -d "${WORK_ROOT}/logs" ]]; then
        local lf
        for lf in "${WORK_ROOT}/logs/"*.err "${WORK_ROOT}/logs/"*.out; do
            [[ -s "$lf" ]] || continue
            printf -- '--- tail %s ---\n' "$(basename "$lf")" >&2
            tail -n 25 "$lf" >&2 || true
        done
    fi
    exit 1
}

emit_named_skip() {
    local cell="$1"
    local reason="$2"
    printf 'SKIP[%s]: %s\n' "$cell" "$reason"
    if [[ "$KATA_QUAL_REQUIRE_REMOTE" == "1" ]]; then
        die "strict remote mode enabled (--strict-remote / KATA_QUAL_REQUIRE_REMOTE=1): ${cell}: ${reason}"
    fi
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run)
                MODE="dry-run"
                shift
                ;;
            --self-test)
                MODE="self-test"
                shift
                ;;
            --run-id)
                [[ $# -ge 2 ]] || die "--run-id requires a value"
                RUN_ID="$2"
                shift 2
                ;;
            --bin-dir)
                [[ $# -ge 2 ]] || die "--bin-dir requires a value"
                BIN_DIR="$2"
                shift 2
                ;;
            --musl-bin-dir)
                [[ $# -ge 2 ]] || die "--musl-bin-dir requires a value"
                MUSL_BIN_DIR="$2"
                shift 2
                ;;
            --env-file)
                [[ $# -ge 2 ]] || die "--env-file requires a value"
                ENV_FILE="$2"
                shift 2
                ;;
            --gateway-host)
                [[ $# -ge 2 && -n "$2" ]] || die "--gateway-host requires a non-empty value"
                KATA_QUAL_GATEWAY_HOST="$2"
                shift 2
                ;;
            --gateway-ip)
                [[ $# -ge 2 && -n "$2" ]] || die "--gateway-ip requires a non-empty value"
                KATA_QUAL_GATEWAY_IP="$2"
                shift 2
                ;;
            --oauth-providers)
                [[ $# -ge 2 && -n "$2" ]] || die "--oauth-providers requires a non-empty value"
                KATA_QUAL_OAUTH_PROVIDERS="$2"
                shift 2
                ;;
            --strict-remote)
                KATA_QUAL_REQUIRE_REMOTE=1
                shift
                ;;
            --skip-models)
                SKIP_MODELS=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "unknown argument: $1"
                ;;
        esac
    done
    if [[ ! "$RUN_ID" =~ ^[A-Za-z0-9._-]+$ ]]; then
        die "invalid --run-id '${RUN_ID}': only [A-Za-z0-9._-] allowed"
    fi
    if [[ -n "$KATA_QUAL_GATEWAY_HOST" ]] && [[ ! "$KATA_QUAL_GATEWAY_HOST" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]*$ ]]; then
        die "invalid --gateway-host '${KATA_QUAL_GATEWAY_HOST}'"
    fi
    if [[ -n "$KATA_QUAL_GATEWAY_IP" ]]; then
        [[ -n "$KATA_QUAL_GATEWAY_HOST" ]] || die "--gateway-ip requires --gateway-host"
        validate_gateway_ipv4 "$KATA_QUAL_GATEWAY_IP"
    fi
    resolve_oauth_providers >/dev/null
}

validate_gateway_ipv4() {
    local ip="$1"
    local oct='([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])'
    if [[ ! "$ip" =~ ^${oct}\.${oct}\.${oct}\.${oct}$ ]]; then
        die "invalid --gateway-ip '${ip}': expected strict dotted IPv4 address"
    fi
    if [[ "$ip" == 127.* || "$ip" == "0.0.0.0" ]]; then
        die "invalid --gateway-ip '${ip}': loopback and unspecified addresses are refused"
    fi
}

resolve_oauth_providers() {
    local raw="$KATA_QUAL_OAUTH_PROVIDERS"
    if [[ -z "$raw" ]]; then
        if [[ -n "$KATA_QUAL_GATEWAY_HOST" ]]; then
            raw="chatgpt"
        else
            raw="claude,chatgpt"
        fi
    fi
    if [[ "$raw" == ,* || "$raw" == *, || "$raw" == *,,* ]]; then
        die "invalid --oauth-providers '${raw}': empty comma-separated entries are refused"
    fi
    local normalized=()
    local item
    IFS=',' read -r -a items <<< "$raw"
    for item in "${items[@]}"; do
        case "$item" in
            claude|chatgpt) normalized+=("$item") ;;
            *) die "invalid --oauth-providers entry '${item}': expected claude and/or chatgpt" ;;
        esac
    done
    [[ ${#normalized[@]} -gt 0 ]] || die "--oauth-providers must not be empty"
    local IFS=','
    printf '%s\n' "${normalized[*]}"
}

remote_hosts() {
    local seen=" "
    local h
    for h in "$KATA_QUAL_KVM_HOST" "$KATA_QUAL_OCI_HOST" "$KATA_QUAL_GATEWAY_HOST"; do
        [[ -n "$h" ]] || continue
        if [[ "$seen" != *" ${h} "* ]]; then
            seen+="${h} "
            printf '%s\n' "$h"
        fi
    done
}

qual_root_for_run_id() {
    local slug="${1#qual-}"
    printf '/tmp/kata-qual-%s\n' "$slug"
}

resolve_main_repo_root() {
    local common_dir
    common_dir="$(git -C "$REPO_ROOT" rev-parse --git-common-dir 2>/dev/null || true)"
    if [[ -n "$common_dir" ]]; then
        (cd "$REPO_ROOT" && cd "$common_dir/.." && pwd)
    else
        printf '%s\n' "$REPO_ROOT"
    fi
}

resolve_bin_dirs() {
    local main_root
    main_root="$(resolve_main_repo_root)"

    if [[ -z "$BIN_DIR" ]]; then
        local cand
        for cand in \
            "${REPO_ROOT}/target/release" \
            "${main_root}/target/release" \
            "${main_root}/.worktrees/gate-snapshot/target/release"; do
            if [[ -x "${cand}/kata-control" && -x "${cand}/kata-worker" && -x "${cand}/kata-gateway" ]]; then
                BIN_DIR="$cand"
                break
            fi
        done
    fi

    if [[ -z "$MUSL_BIN_DIR" ]]; then
        local cand
        for cand in \
            "${REPO_ROOT}/target/x86_64-unknown-linux-musl/release" \
            "${main_root}/target/x86_64-unknown-linux-musl/release" \
            "${REPO_ROOT}/target/x86_64-unknown-linux-musl/debug" \
            "${main_root}/.worktrees/gate-snapshot/target/x86_64-unknown-linux-musl/debug"; do
            if [[ -x "${cand}/kata-vm-init" && -x "${cand}/kata-toolhost" && -x "${cand}/kata-harness" ]]; then
                MUSL_BIN_DIR="$cand"
                break
            fi
        done
    fi

    if [[ -z "$ENV_FILE" ]]; then
        local cand
        for cand in "${REPO_ROOT}/.env" "${main_root}/.env"; do
            if [[ -f "$cand" ]]; then
                ENV_FILE="$cand"
                break
            fi
        done
    fi
}

load_env_file_silently() {
    local path="$1"
    [[ -f "$path" ]] || return 0
    local line key val
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        [[ -z "$line" || "$line" == \#* ]] && continue
        [[ "$line" == *=* ]] || continue
        key="${line%%=*}"
        val="${line#*=}"
        val="${val#\"}"
        val="${val%\"}"
        val="${val#\'}"
        val="${val%\'}"
        case "$key" in
            CLOUDFLARE_ACCOUNT_ID)
                [[ -n "${CLOUDFLARE_ACCOUNT_ID:-}" ]] || CLOUDFLARE_ACCOUNT_ID="$val"
                ;;
            R2_ACCESS_KEY_ID)
                [[ -n "${R2_ACCESS_KEY_ID:-}" ]] || R2_ACCESS_KEY_ID="$val"
                ;;
            R2_SECRET_ACCESS_KEY)
                [[ -n "${R2_SECRET_ACCESS_KEY:-}" ]] || R2_SECRET_ACCESS_KEY="$val"
                ;;
        esac
    done < "$path"
}

# Pure-stdlib Python AWS SigV4 helper for Cloudflare R2 (never prints secrets).
r2_py() {
    R2_EP="$R2_ENDPOINT" \
    R2_BK="$KATA_QUAL_R2_BUCKET" \
    R2_RG="$KATA_QUAL_R2_REGION" \
    R2_AK="$R2_ACCESS_KEY_ID" \
    R2_SK="$R2_SECRET_ACCESS_KEY" \
    python3 - "$@" <<'PY'
import datetime, hashlib, hmac, os, socket, sys, urllib.error, urllib.parse, urllib.request, xml.etree.ElementTree as ET

# Prefer IPv4 for R2 endpoints to avoid 15s-per-AAAA IPv6 connect stalls on IPv4-only links.
_orig_getaddrinfo = socket.getaddrinfo
def _ipv4_first_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    if family == 0:
        res = _orig_getaddrinfo(host, port, socket.AF_INET, type, proto, flags)
        if res:
            return res
    return _orig_getaddrinfo(host, port, family, type, proto, flags)
socket.getaddrinfo = _ipv4_first_getaddrinfo

endpoint = os.environ["R2_EP"].rstrip("/")
bucket = os.environ["R2_BK"]
region = os.environ.get("R2_RG", "auto")
ak = os.environ["R2_AK"]
sk = os.environ["R2_SK"]
parsed = urllib.parse.urlparse(endpoint)
host = parsed.netloc

def sign_headers(method, path_uri, query_pairs, payload_bytes):
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(payload_bytes).hexdigest()
    canon_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in sorted(query_pairs)
    )
    canon_headers = f"host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canon_req = "\n".join([method, path_uri, canon_query, canon_headers, signed_headers, payload_hash])
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    sts = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        scope,
        hashlib.sha256(canon_req.encode()).hexdigest(),
    ])
    def _hmac(key, msg):
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()
    k_date = _hmac(("AWS4" + sk).encode(), date_stamp)
    k_reg = _hmac(k_date, region)
    k_svc = _hmac(k_reg, "s3")
    k_sig = _hmac(k_svc, "aws4_request")
    sig = hmac.new(k_sig, sts.encode(), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
    url = f"{endpoint}{path_uri}" + (f"?{canon_query}" if canon_query else "")
    headers = {
        "Host": host,
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": auth,
    }
    return url, headers

def do_req(method, key="", query_pairs=(), body=b""):
    quoted_key = "/".join(urllib.parse.quote(seg, safe="-_.~") for seg in key.split("/")) if key else ""
    path_uri = f"/{bucket}/{quoted_key}" if quoted_key else f"/{bucket}"
    url, headers = sign_headers(method, path_uri, query_pairs, body)
    req = urllib.request.Request(url, data=body if method in ("PUT", "POST") else None, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read()

cmd = sys.argv[1]
if cmd == "list":
    prefix = sys.argv[2] if len(sys.argv) > 2 else ""
    token = None
    keys = []
    while True:
        qp = [("list-type", "2")]
        if prefix:
            qp.append(("prefix", prefix))
        if token:
            qp.append(("continuation-token", token))
        status, _, data = do_req("GET", "", qp)
        if status != 200:
            sys.stderr.write(f"r2 list failed HTTP {status}\n")
            sys.exit(1)
        root = ET.fromstring(data)
        ns = {"s3": root.tag.split("}")[0].strip("{")} if "}" in root.tag else {}
        def findall(tag):
            return root.findall(f"s3:{tag}", ns) if ns else root.findall(tag)
        def findtext(elem, tag):
            node = elem.find(f"s3:{tag}", ns) if ns else elem.find(tag)
            return node.text if node is not None else None
        for c in findall("Contents"):
            k = findtext(c, "Key")
            if k:
                keys.append(k)
        is_trunc = findtext(root, "IsTruncated")
        token = findtext(root, "NextContinuationToken")
        if is_trunc != "true" or not token:
            break
    for k in sorted(keys):
        print(k)
elif cmd == "put":
    key, payload = sys.argv[2], sys.argv[3].encode()
    status, _, _ = do_req("PUT", key, (), payload)
    if status not in (200, 201):
        sys.stderr.write(f"r2 put {key} failed HTTP {status}\n")
        sys.exit(1)
    print(f"PUT_OK {key} sha256={hashlib.sha256(payload).hexdigest()} bytes={len(payload)}")
elif cmd == "head":
    key = sys.argv[2]
    status, hdrs, _ = do_req("HEAD", key, ())
    if status != 200:
        sys.stderr.write(f"r2 head {key} failed HTTP {status}\n")
        sys.exit(1)
    cl = hdrs.get("Content-Length") or hdrs.get("content-length") or "?"
    print(f"HEAD_OK {key} bytes={cl}")
elif cmd == "get-sha256":
    key = sys.argv[2]
    status, _, data = do_req("GET", key, ())
    if status != 200:
        sys.stderr.write(f"r2 get {key} failed HTTP {status}\n")
        sys.exit(1)
    print(f"GET_OK {key} sha256={hashlib.sha256(data).hexdigest()} bytes={len(data)}")
elif cmd == "delete":
    for key in sys.argv[2:]:
        if not key:
            continue
        status, _, _ = do_req("DELETE", key, ())
        if status not in (200, 204, 404):
            sys.stderr.write(f"r2 delete {key} failed HTTP {status}\n")
            sys.exit(1)
    print(f"DELETE_OK count={len(sys.argv[2:])}")
else:
    sys.stderr.write(f"unknown r2 cmd: {cmd}\n")
    sys.exit(2)
PY
}

# Pure-stdlib helper: computes which R2 keys created during a run should be deleted
# (all keys under qual_prefix + any newly created cas/ keys not in pre_file).
compute_r2_cleanup_keys() {
    local pre_file="$1"
    local post_file="$2"
    local qual_prefix="$3"
    python3 - "$pre_file" "$post_file" "$qual_prefix" <<'PY'
import sys
pre_path, post_path, qual_prefix = sys.argv[1:4]
with open(pre_path, "r", encoding="utf-8") as f:
    pre = {line.strip() for line in f if line.strip()}
with open(post_path, "r", encoding="utf-8") as f:
    post = [line.strip() for line in f if line.strip()]
to_delete = []
for key in post:
    if key.startswith(qual_prefix):
        to_delete.append(key)
    elif key.startswith("cas/") and key not in pre:
        to_delete.append(key)
for key in sorted(set(to_delete)):
    print(key)
PY
}

pick_free_port() {
    python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

wait_log_marker() {
    local log_file="$1"
    local prefix="$2"
    local timeout_secs="${3:-25}"
    local deadline=$((SECONDS + timeout_secs))
    while (( SECONDS < deadline )); do
        if [[ -f "$log_file" ]]; then
            local line
            line="$(grep -m1 -F "$prefix" "$log_file" 2>/dev/null || true)"
            if [[ -n "$line" ]]; then
                printf '%s\n' "${line#*"$prefix"}"
                return 0
            fi
        fi
        sleep 0.2
    done
    return 1
}

stop_pid() {
    local pid="$1"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
        local _
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$pid" 2>/dev/null || return 0
            sleep 0.2
        done
        kill -KILL "$pid" 2>/dev/null || true
    fi
}

ssh_run() {
    local host="$1"
    local cmd="$2"
    ssh "${SSH_OPTS[@]}" "$host" 'bash -s' <<< "export PATH=\"\$HOME/.local/bin:\$HOME/.nix-profile/bin:\$PATH:${PIN_BUSYBOX_STORE}/bin\"; ${cmd}"
}

ssh_run_delegated() {
    local host="$1"
    local cmd="$2"
    local prefix="export XDG_RUNTIME_DIR=\"/run/user/\$(id -u)\"; export DBUS_SESSION_BUS_ADDRESS=\"unix:path=\${XDG_RUNTIME_DIR}/bus\"; "
    ssh_run "$host" "${prefix}systemd-run --user --scope --quiet -p Delegate=yes -- ${cmd}"
}

cleanup() {
    local rc=$?
    set +e
    if [[ "$MODE" != "live" || -z "$WORK_ROOT" ]]; then
        return "$rc"
    fi
    if [[ "$rc" -ne 0 && -d "${WORK_ROOT}/logs" ]]; then
        log "failure diagnostics (rc=${rc}):"
        local lf
        for lf in "${WORK_ROOT}/logs/"*.err "${WORK_ROOT}/logs/"*.out; do
            [[ -s "$lf" ]] || continue
            printf -- '--- tail %s ---\n' "$(basename "$lf")" >&2
            tail -n 20 "$lf" >&2 || true
        done
    fi
    log "teardown: stopping local and remote ephemeral daemons for ${RUN_ID}"
    local pid
    for pid in "${LOCAL_PIDS[@]:-}"; do
        stop_pid "$pid"
    done
    pkill -TERM -f "${WORK_ROOT}" 2>/dev/null || true
    sleep 0.4
    pkill -KILL -f "${WORK_ROOT}" 2>/dev/null || true

    local host
    while IFS= read -r host; do
        if [[ -n "$REMOTE_ROOT" && "$REMOTE_ROOT" == /tmp/kata-qual-* ]]; then
            local remote_cleanup
            remote_cleanup="for pf in '${REMOTE_ROOT}/'*.pid '${REMOTE_ROOT}/gateway/'*.pid; do \
[ -f \"\$pf\" ] || continue; pid=\$(cat \"\$pf\" 2>/dev/null || true); \
[ -n \"\$pid\" ] && kill -TERM \"\$pid\" 2>/dev/null || true; done; \
pkill -TERM -f '${REMOTE_ROOT}' 2>/dev/null || true; sleep 0.4; \
pkill -KILL -f '${REMOTE_ROOT}' 2>/dev/null || true; \
if [ -d '${REMOTE_ROOT}' ]; then chmod -R u+rwX '${REMOTE_ROOT}' 2>/dev/null || true; rm -rf '${REMOTE_ROOT}'; fi"
            ssh_run "$host" "$remote_cleanup" 2>/dev/null || true
        fi
    done < <(remote_hosts)

    if [[ "$R2_CLEANUP_ENABLED" == "1" && -f "$R2_PRE_KEYS_FILE" ]]; then
        local post_keys_file="${WORK_ROOT}/r2-post-keys.txt"
        { r2_py list "cas/" 2>/dev/null || true; r2_py list "${RUN_ID}/" 2>/dev/null || true; } > "$post_keys_file"
        local keys=()
        local k
        while IFS= read -r k; do
            [[ -n "$k" ]] && keys+=("$k")
        done < <(compute_r2_cleanup_keys "$R2_PRE_KEYS_FILE" "$post_keys_file" "${RUN_ID}/")
        if [[ ${#keys[@]} -gt 0 ]]; then
            r2_py delete "${keys[@]}" >/dev/null 2>&1 || true
            log "teardown: deleted ${#keys[@]} run-created R2 object(s) in ${KATA_QUAL_R2_BUCKET}"
        fi
    fi

    if [[ -d "$WORK_ROOT" ]]; then
        chmod -R u+rwX "$WORK_ROOT" 2>/dev/null || true
        rm -rf "$WORK_ROOT" 2>/dev/null || true
    fi
    return "$rc"
}

check_remote_host() {
    local host="$1"
    local cell="$2"
    local require_kvm="$3"
    if ! ssh "${SSH_OPTS[@]}" "$host" 'true' >/dev/null 2>&1; then
        emit_named_skip "$cell" "remote host ${host} unreachable over SSH (ADR 0003 item 6: named SKIP)"
        return 1
    fi
    if [[ "$require_kvm" == "1" ]]; then
        if ! ssh "${SSH_OPTS[@]}" "$host" 'test -r /dev/kvm -a -w /dev/kvm' >/dev/null 2>&1; then
            emit_named_skip "$cell" "remote host ${host} lacks accessible /dev/kvm (ADR 0003 item 6: named SKIP)"
            return 1
        fi
    fi
    return 0
}

ensure_nix_store_paths() {
    local host="$1"
    shift
    local missing=()
    local p
    for p in "$@"; do
        if ! ssh_run "$host" "test -e '${p}'" >/dev/null 2>&1; then
            missing+=("$p")
        fi
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        log "copying ${#missing[@]} pinned Nix store closure(s) to ${host}"
        nix copy --no-check-sigs --to "ssh://${host}" "${missing[@]}" >/dev/null
    fi
}

stage_remote_binaries() {
    local host="$1"
    local include_kvm="$2"
    ssh_run "$host" "mkdir -p '${REMOTE_ROOT}/bin' '${REMOTE_ROOT}/provider-src/toolhost'"
    local files=(
        "${BIN_DIR}/kata-worker"
        "${BIN_DIR}/kata-provider-youki"
        "${BIN_DIR}/kata-oci-hook"
    )
    if [[ "$include_kvm" == "1" ]]; then
        files+=("${BIN_DIR}/kata-provider-firecracker")
    fi
    scp -q "${SSH_OPTS[@]}" "${files[@]}" "${host}:${REMOTE_ROOT}/bin/"
    scp -q "${SSH_OPTS[@]}" "${MUSL_BIN_DIR}/kata-toolhost" "${host}:${REMOTE_ROOT}/bin/kata-toolhost"
    scp -q "${SSH_OPTS[@]}" "${MUSL_BIN_DIR}/kata-harness" "${host}:${REMOTE_ROOT}/bin/kata-harness"
    if [[ "$include_kvm" == "1" ]]; then
        scp -q "${SSH_OPTS[@]}" "${MUSL_BIN_DIR}/kata-vm-init" "${host}:${REMOTE_ROOT}/bin/kata-vm-init"
    fi
    local prep_cmd
    prep_cmd="chmod 0755 '${REMOTE_ROOT}/bin/'* && \
cp '${REMOTE_ROOT}/bin/kata-provider-youki' '${REMOTE_ROOT}/provider-src/' && \
cp '${REMOTE_ROOT}/bin/kata-oci-hook' '${REMOTE_ROOT}/provider-src/' && \
cp '${REMOTE_ROOT}/bin/kata-toolhost' '${REMOTE_ROOT}/provider-src/toolhost/kata-toolhost' && \
cp '${REMOTE_ROOT}/bin/kata-harness' '${REMOTE_ROOT}/provider-src/toolhost/kata-harness' && \
chmod 0755 '${REMOTE_ROOT}/provider-src/toolhost/kata-toolhost' '${REMOTE_ROOT}/provider-src/toolhost/kata-harness'"
    ssh_run "$host" "$prep_cmd"
}

provision_local_provider() {
    mkdir -p "${WORK_ROOT}/provider-src/toolhost"
    cp "${BIN_DIR}/kata-provider-youki" "${WORK_ROOT}/provider-src/"
    cp "${BIN_DIR}/kata-oci-hook" "${WORK_ROOT}/provider-src/"
    cp "${MUSL_BIN_DIR}/kata-toolhost" "${WORK_ROOT}/provider-src/toolhost/kata-toolhost"
    cp "${MUSL_BIN_DIR}/kata-harness" "${WORK_ROOT}/provider-src/toolhost/kata-harness"
    chmod 0755 "${WORK_ROOT}/provider-src/toolhost/kata-toolhost" "${WORK_ROOT}/provider-src/toolhost/kata-harness"
    local out
    out="$(KATA_EXTERNAL_PROVIDER_STORE="${WORK_ROOT}/provider-store" \
        "${BIN_DIR}/kata-worker" sandbox install-external-provider --name youki "${WORK_ROOT}/provider-src")"
    printf '%s\n' "$out" | awk -F= '/^export KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS=/{print $2}'
}

provision_remote_provider() {
    local host="$1"
    local cmd="KATA_EXTERNAL_PROVIDER_STORE='${REMOTE_ROOT}/provider-store' '${REMOTE_ROOT}/bin/kata-worker' sandbox install-external-provider --name youki '${REMOTE_ROOT}/provider-src'"
    local out
    out="$(ssh_run "$host" "$cmd")"
    printf '%s\n' "$out" | awk -F= '/^export KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS=/{print $2}'
}

assert_remote_worker_zero_secrets() {
    local host="$1"
    local node_dir="$2"
    local count
    count="$(ssh_run "$host" "pid=\$(pgrep -f '${REMOTE_ROOT}/bin/kata-worker.*${node_dir}' | head -n1); \
[ -n \"\$pid\" ] || { echo MISSING_PID; exit 0; }; \
tr '\\0' '\\n' < \"/proc/\${pid}/environ\" | grep -cE '^(ANTHROPIC|OPENAI|GEMINI|OPENROUTER)_API_KEY=' || true")"
    [[ "$count" == "0" ]] || die "expected zero provider API key env vars in ${host} (${node_dir}) worker process, got: ${count}"
}

start_remote_gateway() {
    local host="$1"
    local gw_token="$2"
    local oauth_providers="$3"
    local gw_ip="$KATA_QUAL_GATEWAY_IP"
    if [[ -z "$gw_ip" ]]; then
        gw_ip="$(ssh_run "$host" "tailscale ip -4 | head -n1")"
    fi
    [[ -n "$gw_ip" ]] || die "could not determine Tailscale IPv4 on gateway host ${host}"
    validate_gateway_ipv4 "$gw_ip"

    ssh_run "$host" "mkdir -p '${REMOTE_ROOT}/bin' && mkdir -m 0700 -p '${REMOTE_ROOT}/gateway' '${REMOTE_ROOT}/gateway/data' '${REMOTE_ROOT}/gateway/identity' '${REMOTE_ROOT}/gateway/logins'"
    scp -q "${SSH_OPTS[@]}" "${BIN_DIR}/kata-gateway" "${host}:${REMOTE_ROOT}/bin/kata-gateway"
    ssh_run "$host" "chmod 0755 '${REMOTE_ROOT}/bin/kata-gateway'"

    local prov login_file
    IFS=',' read -r -a provs <<< "$oauth_providers"
    for prov in "${provs[@]}"; do
        case "$prov" in
            chatgpt) login_file="openai-chatgpt.json" ;;
            claude) login_file="anthropic-claude.json" ;;
        esac
        [[ -f "${HOME}/.config/kata/logins/${login_file}" ]] \
            || die "missing ${HOME}/.config/kata/logins/${login_file} for --oauth-providers ${oauth_providers}"
        scp -q "${SSH_OPTS[@]}" "${HOME}/.config/kata/logins/${login_file}" \
            "${host}:${REMOTE_ROOT}/gateway/logins/${login_file}"
        ssh_run "$host" "chmod 0600 '${REMOTE_ROOT}/gateway/logins/${login_file}'"
    done

    local gw_port
    gw_port="$(ssh_run "$host" "python3 -c 'import socket; s=socket.socket(); s.bind((\"${gw_ip}\", 0)); print(s.getsockname()[1]); s.close()'")"
    [[ "$gw_port" =~ ^[0-9]+$ ]] || die "failed to pick ephemeral port on ${host}"
    local gw_bind="${gw_ip}:${gw_port}"
    local gw_url="http://${gw_bind}"

    local launch_cmd
    launch_cmd="nohup env -u ANTHROPIC_API_KEY -u OPENAI_API_KEY -u GEMINI_API_KEY -u OPENROUTER_API_KEY \
'${REMOTE_ROOT}/bin/kata-gateway' \
--listen '${gw_bind}' \
--db '${REMOTE_ROOT}/gateway/data/gateway.db' \
--identity-dir '${REMOTE_ROOT}/gateway/identity' \
--login-dir '${REMOTE_ROOT}/gateway/logins' \
--control-token '${gw_token}' \
>'${REMOTE_ROOT}/gateway/gateway.out' 2>'${REMOTE_ROOT}/gateway/gateway.err' </dev/null & \
echo \$! > '${REMOTE_ROOT}/gateway/gateway.pid'"
    ssh_run "$host" "$launch_cmd"

    local gw_deadline=$((SECONDS + 20))
    while (( SECONDS < gw_deadline )); do
        if curl -fsS "${gw_url}/healthz" >/dev/null 2>&1; then
            printf '%s\n' "$gw_url"
            return 0
        fi
        sleep 0.3
    done
    die "remote kata-gateway on ${host} (${gw_url}) failed /healthz"
}

run_dry_run() {
    resolve_bin_dirs
    local oauth_providers work_preview
    oauth_providers="$(resolve_oauth_providers)"
    work_preview="$(qual_root_for_run_id "$RUN_ID")"
    log "DRY-RUN mode (zero SSH, zero network, zero model spend)"
    printf 'run_id=%s\n' "$RUN_ID"
    printf 'work_root=%s\n' "$work_preview"
    printf 'control_ip=%s\n' "$KATA_QUAL_CONTROL_IP"
    printf 'kvm_host=%s (KATA_QUAL_KVM_HOST, requires /dev/kvm + microvm)\n' "$KATA_QUAL_KVM_HOST"
    printf 'oci_host=%s (KATA_QUAL_OCI_HOST, OCI-only)\n' "$KATA_QUAL_OCI_HOST"
    printf 'gateway_host=%s (KATA_QUAL_GATEWAY_HOST, empty=local)\n' "${KATA_QUAL_GATEWAY_HOST:-local}"
    printf 'oauth_providers=%s\n' "$oauth_providers"
    printf 'r2_bucket=%s\n' "$KATA_QUAL_R2_BUCKET"
    printf 'bin_dir=%s\n' "${BIN_DIR:-<unset>}"
    printf 'musl_bin_dir=%s\n' "${MUSL_BIN_DIR:-<unset>}"
    printf 'cells=\n'
    printf '  1. multihost_join_onboarding\n'
    printf '  2. multihost_three_node_r2_fanout\n'
    printf '  3. multihost_heterogeneous_kvm_placement\n'
    printf '  4. multihost_control_restart_resume\n'
    printf '  5. multihost_cloudflare_gateway_anthropic_api (host=%s, microvm S4, model=%s)\n' \
        "$KATA_QUAL_KVM_HOST" "$KATA_QUAL_ANTHROPIC_MODEL"
    printf '  6. multihost_local_gateway_oauth_subscriptions (gateway=%s, worker=%s, providers=%s, claude=%s, chatgpt=%s)\n' \
        "${KATA_QUAL_GATEWAY_HOST:-local}" "$KATA_QUAL_OCI_HOST" "$oauth_providers" \
        "$KATA_QUAL_CLAUDE_OAUTH_MODEL" "$KATA_QUAL_CHATGPT_OAUTH_MODEL"
    printf '  7. multihost_live_cockpit_telemetry\n'
    printf 'dry_run=OK\n'
}

run_self_test() {
    local tmp
    tmp="$(mktemp -d)"

    # 1. Verify dry-run succeeds cleanly without network/SSH.
    local dry_out
    dry_out="$(bash "$0" --dry-run --run-id selftest-01)"
    [[ "$dry_out" == *"dry_run=OK"* ]] || { rm -rf "$tmp"; die "self-test: --dry-run missing dry_run=OK"; }
    [[ "$dry_out" == *"work_root=/tmp/kata-qual-selftest-01"* ]] \
        || { rm -rf "$tmp"; die "self-test: --dry-run missing /tmp/kata-qual- work_root"; }
    local cell
    for cell in \
        multihost_join_onboarding \
        multihost_three_node_r2_fanout \
        multihost_heterogeneous_kvm_placement \
        multihost_control_restart_resume \
        multihost_cloudflare_gateway_anthropic_api \
        multihost_local_gateway_oauth_subscriptions \
        multihost_live_cockpit_telemetry; do
        [[ "$dry_out" == *"$cell"* ]] || { rm -rf "$tmp"; die "self-test: --dry-run missing cell ${cell}"; }
    done

    # 2. Verify invalid --run-id is refused fail-closed.
    if bash "$0" --dry-run --run-id "../escape" >/dev/null 2>&1; then
        rm -rf "$tmp"
        die "self-test: traversal --run-id must be refused"
    fi

    # 3. Verify named-SKIP helper emits SKIP[<cell>]: and returns 0 when non-strict,
    #    and fails closed when KATA_QUAL_REQUIRE_REMOTE=1.
    local skip_out
    skip_out="$(KATA_QUAL_REQUIRE_REMOTE=0 emit_named_skip "multihost_heterogeneous_kvm_placement" "peer offline")"
    [[ "$skip_out" == "SKIP[multihost_heterogeneous_kvm_placement]: peer offline" ]] \
        || { rm -rf "$tmp"; die "self-test: unexpected named-SKIP line: ${skip_out}"; }
    if (KATA_QUAL_REQUIRE_REMOTE=1 emit_named_skip "multihost_heterogeneous_kvm_placement" "peer offline") >/dev/null 2>&1; then
        rm -rf "$tmp"
        die "self-test: strict remote mode must refuse unreachable peer"
    fi

    # 4. Verify R2 cleanup key diff deletes ONLY run-prefix and newly created cas/ keys,
    #    preserving pre-existing cas/ objects and sibling prefixes (e.g. backup-spool-proof-*).
    cat > "${tmp}/pre.txt" <<'EOF'
backup-spool-proof-01/manifest.json
cas/aa/existing0000.sha256
EOF
    cat > "${tmp}/post.txt" <<'EOF'
backup-spool-proof-01/manifest.json
backup-spool-proof-02/manifest.json
cas/aa/existing0000.sha256
cas/bb/new1111.sha256
qual-selftest/probe.json
EOF
    local diff_out
    diff_out="$(compute_r2_cleanup_keys "${tmp}/pre.txt" "${tmp}/post.txt" "qual-selftest/")"
    local expected
    expected=$'cas/bb/new1111.sha256\nqual-selftest/probe.json'
    [[ "$diff_out" == "$expected" ]] \
        || { rm -rf "$tmp"; die "self-test: R2 cleanup key diff mismatch: got '${diff_out}'"; }

    # 5. Verify load_env_file_silently parses values without emitting secrets to stdout/stderr.
    cat > "${tmp}/fake.env" <<'EOF'
CLOUDFLARE_ACCOUNT_ID=acct_test_123
R2_ACCESS_KEY_ID=ak_test_456
R2_SECRET_ACCESS_KEY=sk_must_never_be_printed
EOF
    local env_out
    env_out="$(load_env_file_silently "${tmp}/fake.env" 2>&1)"
    [[ -z "$env_out" ]] || { rm -rf "$tmp"; die "self-test: load_env_file_silently leaked output"; }

    # 6. Verify --gateway-host dry-run defaults to chatgpt OAuth and accepts 4-host mode.
    local gw_dry_out
    gw_dry_out="$(bash "$0" --dry-run --run-id qual-4host --gateway-host tars2)"
    [[ "$gw_dry_out" == *"gateway_host=tars2"* && "$gw_dry_out" == *"oauth_providers=chatgpt"* ]] \
        || { rm -rf "$tmp"; die "self-test: --gateway-host dry-run output unexpected: ${gw_dry_out}"; }
    [[ "$gw_dry_out" == *"work_root=/tmp/kata-qual-4host"* ]] \
        || { rm -rf "$tmp"; die "self-test: qual- prefix should not double in work_root"; }

    # 7. Verify invalid --gateway-host is refused fail-closed.
    if bash "$0" --dry-run --gateway-host "-oProxyCommand=id" >/dev/null 2>&1; then
        rm -rf "$tmp"
        die "self-test: flag-like --gateway-host must be refused"
    fi

    # 8. Verify invalid --oauth-providers is refused fail-closed.
    if bash "$0" --dry-run --oauth-providers "chatgpt,bogus" >/dev/null 2>&1; then
        rm -rf "$tmp"
        die "self-test: invalid --oauth-providers must be refused"
    fi

    # 9. Verify remote_hosts includes gateway host and deduplicates cleanly.
    local hosts_out
    hosts_out="$(KATA_QUAL_KVM_HOST=tars3 KATA_QUAL_OCI_HOST=tars0 KATA_QUAL_GATEWAY_HOST=tars2 remote_hosts | tr '\n' ',')"
    [[ "$hosts_out" == "tars3,tars0,tars2," ]] \
        || { rm -rf "$tmp"; die "self-test: unexpected remote_hosts: ${hosts_out}"; }

    # 10. Verify --gateway-ip refuses orphan flag, non-IPv4, leading '-', loopback, and unspecified,
    #     while accepting a valid non-loopback IPv4 paired with --gateway-host.
    if bash "$0" --dry-run --gateway-ip "100.95.154.4" >/dev/null 2>&1; then
        rm -rf "$tmp"
        die "self-test: --gateway-ip without --gateway-host must be refused"
    fi
    local bad_ip
    for bad_ip in "not-an-ip" "-x" "127.0.0.1" "127.1.2.3" "0.0.0.0" "256.1.2.3" "100.95.154"; do
        if bash "$0" --dry-run --gateway-host tars2 --gateway-ip "$bad_ip" >/dev/null 2>&1; then
            rm -rf "$tmp"
            die "self-test: invalid --gateway-ip '${bad_ip}' must be refused"
        fi
    done
    local gw_ip_out
    gw_ip_out="$(bash "$0" --dry-run --gateway-host tars2 --gateway-ip "100.95.154.4")"
    [[ "$gw_ip_out" == *"dry_run=OK"* ]] \
        || { rm -rf "$tmp"; die "self-test: valid --gateway-host + --gateway-ip must succeed"; }

    # 11. Verify explicit empty CLI values are refused fail-closed.
    if bash "$0" --dry-run --gateway-host "" >/dev/null 2>&1; then
        rm -rf "$tmp"
        die "self-test: empty --gateway-host must be refused"
    fi
    if bash "$0" --dry-run --gateway-host tars2 --gateway-ip "" >/dev/null 2>&1; then
        rm -rf "$tmp"
        die "self-test: empty --gateway-ip must be refused"
    fi
    if bash "$0" --dry-run --oauth-providers "" >/dev/null 2>&1; then
        rm -rf "$tmp"
        die "self-test: empty --oauth-providers must be refused"
    fi

    # 12. Verify malformed CSV --oauth-providers (leading/trailing/empty commas) are refused.
    local bad_csv
    for bad_csv in "chatgpt," ",chatgpt" "chatgpt,,claude"; do
        if bash "$0" --dry-run --oauth-providers "$bad_csv" >/dev/null 2>&1; then
            rm -rf "$tmp"
            die "self-test: malformed --oauth-providers '${bad_csv}' must be refused"
        fi
    done

    rm -rf "$tmp"
    printf 'qualify-multihost self-test: PASS (12/12 checks)\n'
}

write_control_config() {
    local cfg_path="$1"
    local data_dir="$2"
    local api_bind="$3"
    cat > "$cfg_path" <<EOF
[node]
id = "kata-qual-control-${RUN_ID}"
data_dir = "${data_dir}"
environment = { label = "qual-busybox-getent", system = "x86_64-linux", nixpkgs_attribute = "nixpkgs#pkgsStatic.busybox", store_paths = ["${PIN_BUSYBOX_STORE}", "${PIN_GETENT_STORE}"], path_prepend = ["${PIN_BUSYBOX_STORE}/bin", "${PIN_GETENT_STORE}/bin"], integrity_policy = { verify = "nar_hash_only", sigs_needed = 0, required_signers = [], allow_unsigned_content_addressed = true, verify_contents_at_declare = true } }

[workers]
dispatch_deadline_ms = 30000
heartbeat_interval_ms = 1000
heartbeat_grace_ms = 10000
max_workers = 8

[api]
bind = "${api_bind}"
[api.auth]
type = "disabled"

[agents.shell]

[agents.anthropic_api]
adapter = "nanocode_anthropic"
model = "${KATA_QUAL_ANTHROPIC_MODEL}"
credential = { mode = "api_key", source = "env:ANTHROPIC_API_KEY" }

[agents.claude_oauth]
adapter = "nanocode_anthropic"
model = "${KATA_QUAL_CLAUDE_OAUTH_MODEL}"
credential = { mode = "subscription", source = "kata_login" }

[agents.chatgpt_oauth]
adapter = "nanocode_openai"
model = "${KATA_QUAL_CHATGPT_OAUTH_MODEL}"
credential = { mode = "subscription", source = "kata_login" }
EOF
}

run_live() {
    resolve_bin_dirs
    [[ -n "$BIN_DIR" && -x "${BIN_DIR}/kata-control" ]] || die "release binaries not found; pass --bin-dir"
    [[ -n "$MUSL_BIN_DIR" && -x "${MUSL_BIN_DIR}/kata-vm-init" && -x "${MUSL_BIN_DIR}/kata-toolhost" && -x "${MUSL_BIN_DIR}/kata-harness" ]] \
        || die "static musl kata-vm-init/kata-toolhost/kata-harness not found; pass --musl-bin-dir"
    [[ -n "$ENV_FILE" && -f "$ENV_FILE" ]] || die ".env file not found; pass --env-file"

    load_env_file_silently "$ENV_FILE"
    [[ -n "$CLOUDFLARE_ACCOUNT_ID" && -n "$R2_ACCESS_KEY_ID" && -n "$R2_SECRET_ACCESS_KEY" ]] \
        || die "R2 credentials missing from ${ENV_FILE}"
    R2_ENDPOINT="https://${CLOUDFLARE_ACCOUNT_ID}.r2.cloudflarestorage.com"

    # Check remote peer reachability (ADR 0003 item 6 named SKIP if offline).
    check_remote_host "$KATA_QUAL_KVM_HOST" "multihost_heterogeneous_kvm_placement" 1 || exit 0
    check_remote_host "$KATA_QUAL_OCI_HOST" "multihost_join_onboarding" 0 || exit 0
    if [[ -n "$KATA_QUAL_GATEWAY_HOST" && "$SKIP_MODELS" != "1" ]]; then
        check_remote_host "$KATA_QUAL_GATEWAY_HOST" "multihost_local_gateway_oauth_subscriptions" 0 || exit 0
    fi

    WORK_ROOT="$(qual_root_for_run_id "$RUN_ID")"
    REMOTE_ROOT="$WORK_ROOT"
    mkdir -p "$WORK_ROOT/control-data" "$WORK_ROOT/logs" "$WORK_ROOT/packs" "$WORK_ROOT/oauth-backup"
    trap cleanup EXIT INT TERM

    log "=== Phase 0: Provisioning pinned Nix closures, binaries, and OAuth backup (${RUN_ID}) ==="
    local pre_login_fingerprint=""
    if [[ -d "${HOME}/.config/kata/logins" ]]; then
        pre_login_fingerprint="$(
            for f in "${HOME}/.config/kata/logins/"*.json; do
                [[ -f "$f" ]] || continue
                printf '%s %s %s\n' "$(basename "$f")" "$(stat -c '%a' "$f")" "$(sha256sum "$f" | awk '{print $1}')"
            done
        )"
    fi
    if [[ -f "${HOME}/.config/kata/logins/anthropic-claude.json" ]]; then
        install -m 0600 "${HOME}/.config/kata/logins/anthropic-claude.json" \
            "${WORK_ROOT}/oauth-backup/anthropic-claude.json"
    fi
    if [[ -f "${HOME}/.config/kata/logins/openai-chatgpt.json" ]]; then
        install -m 0600 "${HOME}/.config/kata/logins/openai-chatgpt.json" \
            "${WORK_ROOT}/oauth-backup/openai-chatgpt.json"
    fi

    ensure_nix_store_paths "$KATA_QUAL_KVM_HOST" \
        "$PIN_YOUKI_STORE" "$PIN_FIRECRACKER_STORE" "$PIN_EROFS_STORE" "$PIN_KERNEL_STORE" \
        "$PIN_BUSYBOX_STORE" "$PIN_GETENT_STORE"
    ensure_nix_store_paths "$KATA_QUAL_OCI_HOST" \
        "$PIN_YOUKI_STORE" "$PIN_BUSYBOX_STORE" "$PIN_GETENT_STORE"

    stage_remote_binaries "$KATA_QUAL_KVM_HOST" 1
    stage_remote_binaries "$KATA_QUAL_OCI_HOST" 0

    # Ensure pinned youki AppArmor profile is loaded on Ubuntu OCI host if restricted.
    if ! ssh_run_delegated "$KATA_QUAL_OCI_HOST" "'${REMOTE_ROOT}/bin/kata-worker' certify --isolation oci" >/dev/null 2>&1; then
        log "installing pinned youki AppArmor profile on ${KATA_QUAL_OCI_HOST} via kata-worker host apparmor-install"
        ssh_run "$KATA_QUAL_OCI_HOST" "sudo '${REMOTE_ROOT}/bin/kata-worker' host apparmor-install"
    fi
    ssh_run_delegated "$KATA_QUAL_OCI_HOST" "'${REMOTE_ROOT}/bin/kata-worker' certify --isolation oci --format json" >/dev/null
    ssh_run_delegated "$KATA_QUAL_KVM_HOST" "'${REMOTE_ROOT}/bin/kata-worker' certify --isolation oci --format json" >/dev/null
    ssh_run_delegated "$KATA_QUAL_KVM_HOST" "'${REMOTE_ROOT}/bin/kata-worker' certify --isolation microvm --firecracker-init-bin '${REMOTE_ROOT}/bin/kata-vm-init' --format json" >/dev/null
    log "containment certification PASSED on tars1, ${KATA_QUAL_KVM_HOST} (OCI+KVM), and ${KATA_QUAL_OCI_HOST} (OCI)"

    local addr_tars1 addr_tars3 addr_tars0
    addr_tars1="$(provision_local_provider)"
    addr_tars3="$(provision_remote_provider "$KATA_QUAL_KVM_HOST")"
    addr_tars0="$(provision_remote_provider "$KATA_QUAL_OCI_HOST")"

    # Snapshot pre-existing R2 cas/ keys before any upload.
    R2_PRE_KEYS_FILE="${WORK_ROOT}/r2-pre-keys.txt"
    r2_py list "cas/" > "$R2_PRE_KEYS_FILE"
    R2_CLEANUP_ENABLED=1

    # Initialize isolated fixture git repo + kata-effects.
    local repo="${WORK_ROOT}/repo"
    mkdir -p "$repo"
    git -C "$repo" init -b main >/dev/null
    git -C "$repo" config user.name "Kata Qual Bot"
    git -C "$repo" config user.email "kata-qual@example.invalid"
    printf 'kata multi-host qualification fixture (%s)\n' "$RUN_ID" > "${repo}/README.md"
    git -C "$repo" add README.md
    git -C "$repo" commit -m "initial fixture commit" >/dev/null

    local control_identity="${WORK_ROOT}/control-identity"
    local ctrl_pub
    ctrl_pub="$("${BIN_DIR}/kata-control" keygen --out-dir "$control_identity")"
    local effects_sock="${WORK_ROOT}/effects.sock"
    "${BIN_DIR}/kata-effects" \
        --repo "$repo" \
        --socket "$effects_sock" \
        --control-pubkey "$ctrl_pub" \
        --commit-name "Kata Qual Bot" \
        --commit-email "kata-qual@example.invalid" \
        >"${WORK_ROOT}/logs/effects.out" 2>"${WORK_ROOT}/logs/effects.err" &
    LOCAL_PIDS+=("$!")
    wait_log_marker "${WORK_ROOT}/logs/effects.err" "KATA_EFFECTS_LISTENING=" 20 >/dev/null \
        || die "kata-effects failed to start"

    # Choose ephemeral ports: loopback for auth-disabled control API, Tailscale IP
    # for Ed25519-authenticated node sessions and bearer-authenticated content plane.
    local api_port ws_port cp_port cp_token
    api_port="$(pick_free_port)"
    ws_port="$(pick_free_port)"
    cp_port="$(pick_free_port)"
    cp_token="qual-cp-${RUN_ID}"
    local api_bind="127.0.0.1:${api_port}"
    local ws_bind="${KATA_QUAL_CONTROL_IP}:${ws_port}"
    local cp_bind="${KATA_QUAL_CONTROL_IP}:${cp_port}"
    local api_url="http://${api_bind}"
    local ws_url="ws://${ws_bind}/ws"
    local cp_url="http://${cp_bind}"

    local cfg_path="${WORK_ROOT}/kata.toml"
    write_control_config "$cfg_path" "${WORK_ROOT}/control-data" "$api_bind"

    start_control() {
        local log_tag="$1"
        shift
        KATA_R2_ACCESS_KEY_ID="$R2_ACCESS_KEY_ID" \
        KATA_R2_SECRET_ACCESS_KEY="$R2_SECRET_ACCESS_KEY" \
        "${BIN_DIR}/kata-control" serve \
            --config "$cfg_path" \
            --identity-dir "$control_identity" \
            --effects-socket "$effects_sock" \
            --content-plane-listen "$cp_bind" \
            --content-plane-token "$cp_token" \
            --r2-endpoint "$R2_ENDPOINT" \
            --r2-bucket "$KATA_QUAL_R2_BUCKET" \
            --r2-region "$KATA_QUAL_R2_REGION" \
            --node-session-listen "$ws_bind" \
            --node-lease-ttl-ms 30000 \
            --node-renew-interval-ms 2000 \
            --node-kill-bound-ms 1000 \
            --node-settlement-slack-ms 1000 \
            "$@" \
            >"${WORK_ROOT}/logs/control-${log_tag}.out" \
            2>"${WORK_ROOT}/logs/control-${log_tag}.err" &
        CTRL_PID="$!"
        LOCAL_PIDS+=("$CTRL_PID")
        wait_log_marker "${WORK_ROOT}/logs/control-${log_tag}.err" "KATA_CONTROL_LISTENING=" 25 >/dev/null \
            || die "kata-control (${log_tag}) failed to start"
        wait_log_marker "${WORK_ROOT}/logs/control-${log_tag}.err" "KATA_CONTENT_PLANE_R2=" 10 >/dev/null \
            || die "kata-control (${log_tag}) did not attach R2ContentPlane"
    }

    local CTRL_PID=""
    start_control "phase1"

    log "=== Criterion 1 (multihost_join_onboarding): zero-config kata-worker join over Tailscale ==="
    local tok_t1="${WORK_ROOT}/tok-t1.txt"
    local tok_t3_oci="${WORK_ROOT}/tok-t3-oci.txt"
    local tok_t3_kvm="${WORK_ROOT}/tok-t3-kvm.txt"
    local tok_t0="${WORK_ROOT}/tok-t0.txt"
    for spec in \
        "tars1-oci:${tok_t1}" \
        "tars3-oci:${tok_t3_oci}" \
        "tars3-kvm:${tok_t3_kvm}" \
        "tars0-oci:${tok_t0}"; do
        local nname="${spec%%:*}"
        local tfile="${spec#*:}"
        "${BIN_DIR}/kata-control" node join-token \
            --config "$cfg_path" \
            --identity-dir "$control_identity" \
            --name "$nname" \
            --control-url "$ws_url" \
            --content-plane-url "$cp_url" \
            --r2-endpoint "$R2_ENDPOINT" \
            --r2-bucket "$KATA_QUAL_R2_BUCKET" \
            --slots 1 \
            --ttl-secs 600 \
            --out "$tfile" >/dev/null
    done

    "${BIN_DIR}/kata-worker" join --token-file "$tok_t1" --data-dir "${WORK_ROOT}/node-tars1-oci" --format json \
        >"${WORK_ROOT}/logs/join-tars1-oci.json"
    scp -q "${SSH_OPTS[@]}" "$tok_t3_oci" "${KATA_QUAL_KVM_HOST}:${REMOTE_ROOT}/tok-t3-oci.txt"
    scp -q "${SSH_OPTS[@]}" "$tok_t3_kvm" "${KATA_QUAL_KVM_HOST}:${REMOTE_ROOT}/tok-t3-kvm.txt"
    scp -q "${SSH_OPTS[@]}" "$tok_t0" "${KATA_QUAL_OCI_HOST}:${REMOTE_ROOT}/tok-t0.txt"
    local join_t3_cmd="chmod 0600 '${REMOTE_ROOT}/tok-t3-oci.txt' '${REMOTE_ROOT}/tok-t3-kvm.txt' && \
'${REMOTE_ROOT}/bin/kata-worker' join --token-file '${REMOTE_ROOT}/tok-t3-oci.txt' --data-dir '${REMOTE_ROOT}/node-tars3-oci' --format json > '${REMOTE_ROOT}/join-tars3-oci.json' && \
'${REMOTE_ROOT}/bin/kata-worker' join --token-file '${REMOTE_ROOT}/tok-t3-kvm.txt' --data-dir '${REMOTE_ROOT}/node-tars3-kvm' --format json > '${REMOTE_ROOT}/join-tars3-kvm.json'"
    ssh_run "$KATA_QUAL_KVM_HOST" "$join_t3_cmd"
    local join_t0_cmd="chmod 0600 '${REMOTE_ROOT}/tok-t0.txt' && \
'${REMOTE_ROOT}/bin/kata-worker' join --token-file '${REMOTE_ROOT}/tok-t0.txt' --data-dir '${REMOTE_ROOT}/node-tars0-oci' --format json > '${REMOTE_ROOT}/join-tars0-oci.json'"
    ssh_run "$KATA_QUAL_OCI_HOST" "$join_t0_cmd"

    # Start the 3 OCI workers (slots=1 each) for Criterion 1 & 2.
    env -u ANTHROPIC_API_KEY -u OPENAI_API_KEY -u GEMINI_API_KEY -u OPENROUTER_API_KEY \
        KATA_EXTERNAL_PROVIDER_STORE="${WORK_ROOT}/provider-store" \
        KATA_EXTERNAL_EXECUTION_PROVIDER="youki" \
        KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS="$addr_tars1" \
        systemd-run --user --scope --quiet -p Delegate=yes -- \
        "${BIN_DIR}/kata-worker" connect \
            --isolation oci \
            --control-url "$ws_url" \
            --control-pubkey "$ctrl_pub" \
            --state-dir "${WORK_ROOT}/node-tars1-oci/state" \
            --identity-dir "${WORK_ROOT}/node-tars1-oci/identity" \
            --content-plane-url "$cp_url" \
            --content-plane-token "$cp_token" \
            --slots 1 --heartbeat-ms 500 \
        >"${WORK_ROOT}/logs/worker-tars1-oci.out" 2>"${WORK_ROOT}/logs/worker-tars1-oci.err" &
    local PID_T1_OCI="$!"
    LOCAL_PIDS+=("$PID_T1_OCI")

    start_remote_worker() {
        local host="$1"
        local node_dir="$2"
        local iso="$3"
        local extra_env="$4"
        local extra_args="$5"
        local log_name="$6"
        local cmd
        cmd="export XDG_RUNTIME_DIR=/run/user/\$(id -u); export DBUS_SESSION_BUS_ADDRESS=\"unix:path=\${XDG_RUNTIME_DIR}/bus\"; \
nohup env -u ANTHROPIC_API_KEY -u OPENAI_API_KEY -u GEMINI_API_KEY -u OPENROUTER_API_KEY ${extra_env} \
systemd-run --user --scope --quiet -p Delegate=yes -- \
'${REMOTE_ROOT}/bin/kata-worker' connect \
--isolation '${iso}' \
--control-url '${ws_url}' \
--control-pubkey '${ctrl_pub}' \
--state-dir '${REMOTE_ROOT}/${node_dir}/state' \
--identity-dir '${REMOTE_ROOT}/${node_dir}/identity' \
--content-plane-url '${cp_url}' \
--content-plane-token '${cp_token}' \
--slots 1 --heartbeat-ms 500 ${extra_args} \
>'${REMOTE_ROOT}/${log_name}.out' 2>'${REMOTE_ROOT}/${log_name}.err' </dev/null & \
echo \$! > '${REMOTE_ROOT}/${log_name}.pid'"
        ssh_run "$host" "$cmd"
    }

    start_remote_worker "$KATA_QUAL_KVM_HOST" "node-tars3-oci" "oci" \
        "KATA_EXTERNAL_PROVIDER_STORE='${REMOTE_ROOT}/provider-store' KATA_EXTERNAL_EXECUTION_PROVIDER='youki' KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS='${addr_tars3}'" \
        "" "worker-tars3-oci"
    start_remote_worker "$KATA_QUAL_OCI_HOST" "node-tars0-oci" "oci" \
        "KATA_EXTERNAL_PROVIDER_STORE='${REMOTE_ROOT}/provider-store' KATA_EXTERNAL_EXECUTION_PROVIDER='youki' KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS='${addr_tars0}'" \
        "" "worker-tars0-oci"

    wait_log_marker "${WORK_ROOT}/logs/worker-tars1-oci.err" "KATA_WORKER_CONNECTED=" 20 >/dev/null \
        || die "tars1-oci worker failed to connect"
    local deadline=$((SECONDS + 25))
    while (( SECONDS < deadline )); do
        local connected
        connected="$(curl -sS "${api_url}/api/v1/workers" | jq 'length' 2>/dev/null || echo 0)"
        if [[ "$connected" -ge 3 ]]; then
            break
        fi
        sleep 0.5
    done
    local node_list workers_json
    node_list="$("${BIN_DIR}/kata-control" node list --config "$cfg_path" --identity-dir "$control_identity")"
    workers_json="$(curl -sS "${api_url}/api/v1/workers")"
    printf '%s\n' "$node_list" | jq -e 'length >= 4' >/dev/null \
        || die "expected 4 admitted nodes in admission.db: ${node_list}"
    printf '%s\n' "$workers_json" | jq -e 'length >= 3' >/dev/null \
        || die "expected >= 3 connected workers on /api/v1/workers: ${workers_json}"
    log "Criterion 1 PASS: 4 nodes enrolled via kata-worker join and 3 OCI workers connected"
    printf '  admitted_nodes=%s\n' "$(printf '%s\n' "$node_list" | jq -c '[.[] | {node_name, state, slots}]')"
    printf '  connected_workers=%s\n' "$(printf '%s\n' "$workers_json" | jq -c '[.[] | {id, capabilities, alive, slots}]')"

    log "=== Criterion 2 (multihost_three_node_r2_fanout): 3-node parallel shell_capture_stage over R2 ==="
    local r2_put_proof r2_head_proof r2_get_proof
    r2_put_proof="$(r2_py put "${RUN_ID}/probe.json" "{\"run_id\":\"${RUN_ID}\",\"criterion\":\"r2-fanout\"}")"
    r2_head_proof="$(r2_py head "${RUN_ID}/probe.json")"
    r2_get_proof="$(r2_py get-sha256 "${RUN_ID}/probe.json")"
    printf '  r2_probe: %s | %s | %s\n' "$r2_put_proof" "$r2_head_proof" "$r2_get_proof"
    mkdir -p "${WORK_ROOT}/packs/kata"
    cp "${REPO_ROOT}/workflows/std/kata/std.star" "${WORK_ROOT}/packs/kata/std.star"
    cat > "${WORK_ROOT}/packs/fanout.star" <<'EOF'
load("kata/std.star", "shell_capture_stage")

_CAPTURE = contract("fanout_capture", {
    "passed": field("bool"),
    "exit_code": field("integer"),
    "stdout_tail": field("string"),
    "stderr_tail": field("string"),
    "output_tail": field("string"),
})

s1 = shell_capture_stage(
    id = "fan_a",
    reads = "whole-tree",
    produces = _CAPTURE,
    run = """
sleep 3
printf 'stage=fan_a "quoted" host=%s\nline2 kernel=%s\n' "$(hostname)" "$(uname -r)"
""",
)
s2 = shell_capture_stage(
    id = "fan_b",
    reads = "whole-tree",
    produces = _CAPTURE,
    run = """
sleep 3
printf 'stage=fan_b "quoted" host=%s\nline2 kernel=%s\n' "$(hostname)" "$(uname -r)"
""",
)
s3 = shell_capture_stage(
    id = "fan_c",
    reads = "whole-tree",
    produces = _CAPTURE,
    run = """
sleep 3
printf 'stage=fan_c "quoted" host=%s\nline2 kernel=%s\n' "$(hostname)" "$(uname -r)"
""",
)
workflow("qual-three-node-fanout", description = "3-node parallel R2 fanout", root = [s1, s2, s3])
EOF
    "${BIN_DIR}/kata" --api-url "$api_url" run "${WORK_ROOT}/packs/fanout.star" --watch \
        >"${WORK_ROOT}/logs/fanout-run.out" 2>"${WORK_ROOT}/logs/fanout-run.err"
    local fanout_exec_id
    fanout_exec_id="$("${BIN_DIR}/kata" --api-url "$api_url" --format json ps | jq -r '(if type == "array" then . else .executions end)[0].id')"
    local fanout_rows distinct_workers
    fanout_rows="$(sqlite3 "file:${WORK_ROOT}/control-data/operational.db?mode=ro" \
        "SELECT stage_id, worker_id FROM attempts WHERE stage_id IN ('fan_a','fan_b','fan_c') ORDER BY stage_id;")"
    distinct_workers="$(sqlite3 "file:${WORK_ROOT}/control-data/operational.db?mode=ro" \
        "SELECT COUNT(DISTINCT worker_id) FROM attempts WHERE stage_id IN ('fan_a','fan_b','fan_c');")"
    [[ "$distinct_workers" -eq 3 ]] \
        || die "expected 3 distinct workers across fanout, got ${distinct_workers}: ${fanout_rows}"
    local intake_t1 intake_t3 intake_t0
    intake_t1="$(sqlite3 "file:${WORK_ROOT}/node-tars1-oci/state/intake_journal.db?mode=ro" "SELECT COUNT(*) FROM intake_entries;")"
    intake_t3="$(ssh_run "$KATA_QUAL_KVM_HOST" "sqlite3 'file:${REMOTE_ROOT}/node-tars3-oci/state/intake_journal.db?mode=ro' 'SELECT COUNT(*) FROM intake_entries;'")"
    intake_t0="$(ssh_run "$KATA_QUAL_OCI_HOST" "sqlite3 'file:${REMOTE_ROOT}/node-tars0-oci/state/intake_journal.db?mode=ro' 'SELECT COUNT(*) FROM intake_entries;'")"
    [[ "$intake_t1" -ge 1 && "$intake_t3" -ge 1 && "$intake_t0" -ge 1 ]] \
        || die "expected >=1 intake_journal entry on each host (tars1=${intake_t1}, tars3=${intake_t3}, tars0=${intake_t0})"
    local fanout_show
    fanout_show="$("${BIN_DIR}/kata" --api-url "$api_url" --format json run show "$fanout_exec_id")"
    [[ "$fanout_show" == *'stage=fan_a'* && "$fanout_show" == *'line2 kernel='* ]] \
        || die "expected structured quoted/multiline capture in run show"
    local post_cas_file new_cas_keys new_cas_count sample_cas_key
    post_cas_file="${WORK_ROOT}/r2-fanout-cas.txt"
    r2_py list "cas/" > "$post_cas_file"
    new_cas_keys="$(compute_r2_cleanup_keys "$R2_PRE_KEYS_FILE" "$post_cas_file" "${RUN_ID}/" | grep '^cas/' || true)"
    new_cas_count="$(printf '%s\n' "$new_cas_keys" | grep -c '^cas/' || true)"
    [[ "$new_cas_count" -gt 0 ]] || die "expected newly uploaded CAS objects in R2 bucket ${KATA_QUAL_R2_BUCKET}"
    sample_cas_key="$(printf '%s\n' "$new_cas_keys" | head -n1)"
    printf '  fanout_exec_id=%s distinct_workers=%s\n' "$fanout_exec_id" "$distinct_workers"
    printf '  operational_attempts:\n%s\n' "$fanout_rows"
    printf '  host_intake_journals: tars1=%s %s=%s %s=%s\n' \
        "$intake_t1" "$KATA_QUAL_KVM_HOST" "$intake_t3" "$KATA_QUAL_OCI_HOST" "$intake_t0"
    printf '  r2_new_cas_objects=%s sample=%s\n' "$new_cas_count" "$(r2_py get-sha256 "$sample_cas_key")"
    log "Criterion 2 PASS: 3-node parallel shell_capture_stage completed over zero-shared-FS Cloudflare R2"

    log "=== Criterion 3 (multihost_heterogeneous_kvm_placement): remote Firecracker KVM placement ==="
    cat > "${WORK_ROOT}/packs/microvm.star" <<'EOF'
_KVM_PROBE = contract("kvm_probe_result", {
    "kernel": field("string"),
    "hw_nics": field("integer"),
    "host": field("string"),
})

fc_rw = sandbox_profile(workspace = "rw", net = "offline", isolation = "microvm")
probe = stage(
    id = "kvm_probe",
    agent = "shell",
    sandbox = fc_rw,
    run = """
hw_nics=$(ls -d /sys/class/net/*/device 2>/dev/null | wc -l)
printf '{"kernel":"%s","hw_nics":%s,"host":"%s"}\n' "$(uname -r)" "$hw_nics" "$(hostname)"
""",
    produces = _KVM_PROBE,
)
workflow("qual-microvm-kvm", description = "Heterogeneous KVM placement proof", root = [probe])
EOF
    local refused_out=""
    if refused_out="$("${BIN_DIR}/kata" --api-url "$api_url" run "${WORK_ROOT}/packs/microvm.star" --watch 2>&1)"; then
        die "microvm workflow MUST fail closed when only OCI workers are connected"
    fi
    [[ "$refused_out" == *"isolation_class_unavailable"* ]] \
        || die "expected isolation_class_unavailable on OCI-only pool, got: ${refused_out}"
    printf '  oci_only_refusal: isolation_class_unavailable verified (zero fallback to %s)\n' "$KATA_QUAL_OCI_HOST"

    start_remote_worker "$KATA_QUAL_KVM_HOST" "node-tars3-kvm" "microvm" \
        "KATA_FIRECRACKER_HARNESS_BIN='${REMOTE_ROOT}/bin/kata-harness'" \
        "--firecracker-provider-bin '${REMOTE_ROOT}/bin/kata-provider-firecracker' --firecracker-init-bin '${REMOTE_ROOT}/bin/kata-vm-init' --firecracker-toolhost-bin '${REMOTE_ROOT}/bin/kata-toolhost' --firecracker-harness-bin '${REMOTE_ROOT}/bin/kata-harness'" \
        "worker-tars3-kvm"
    local kvm_deadline=$((SECONDS + 25))
    while (( SECONDS < kvm_deadline )); do
        if curl -sS "${api_url}/api/v1/workers" | jq -e '[.[] | select(.alive == true and (.id | contains("tars3-kvm")))] | length >= 1' >/dev/null 2>&1; then
            break
        fi
        sleep 0.5
    done
    printf '  workers_with_kvm=%s\n' "$(curl -sS "${api_url}/api/v1/workers" | jq -c '[.[] | {id, capabilities, alive, slots}]')"
    "${BIN_DIR}/kata" --api-url "$api_url" run "${WORK_ROOT}/packs/microvm.star" --watch \
        >"${WORK_ROOT}/logs/microvm-run.out" 2>"${WORK_ROOT}/logs/microvm-run.err"
    local kvm_exec_id kvm_show kvm_worker kvm_intake
    kvm_exec_id="$("${BIN_DIR}/kata" --api-url "$api_url" --format json ps | jq -r '[(if type == "array" then . else .executions end)[] | select(.status == "completed" or .status == "Completed")][0].id')"
    kvm_show="$("${BIN_DIR}/kata" --api-url "$api_url" --format json run show "$kvm_exec_id")"
    [[ "$kvm_show" == *"6.18.53"* ]] || die "expected pinned Firecracker guest kernel 6.18.53 in microvm output: ${kvm_show}"
    kvm_worker="$(sqlite3 "file:${WORK_ROOT}/control-data/operational.db?mode=ro" \
        "SELECT worker_id FROM attempts WHERE stage_id = 'kvm_probe' AND finished_at_ms IS NOT NULL ORDER BY created_at_ms DESC LIMIT 1;")"
    kvm_intake="$(ssh_run "$KATA_QUAL_KVM_HOST" "sqlite3 'file:${REMOTE_ROOT}/node-tars3-kvm/state/intake_journal.db?mode=ro' 'SELECT COUNT(*) FROM intake_entries;'")"
    [[ "$kvm_intake" -ge 1 ]] || die "expected >=1 intake_journal entry on ${KATA_QUAL_KVM_HOST} microvm node"
    printf '  kvm_exec_id=%s worker_id=%s remote_kvm_intake_entries=%s guest_kernel=6.18.53\n' \
        "$kvm_exec_id" "$kvm_worker" "$kvm_intake"
    log "Criterion 3 PASS: fail-closed OCI-only refusal + remote Firecracker KVM execution on ${KATA_QUAL_KVM_HOST}"

    log "=== Criterion 4 (multihost_control_restart_resume): SIGKILL kata-control + remote Hello::Resume ==="
    # Stop local tars1-oci and tars3-oci so the 16s stage runs deterministically on remote tars0-oci.
    stop_pid "$PID_T1_OCI"
    ssh_run "$KATA_QUAL_KVM_HOST" "pkill -TERM -f 'node-tars3-oci' 2>/dev/null || true"
    sleep 2
    cat > "${WORK_ROOT}/packs/resume.star" <<'EOF'
s = stage(
    id = "long_remote",
    agent = "shell",
    run = """
sleep 16
printf '{"resumed":"ok"}\n'
""",
    outputs = {"resumed": "string"},
)
workflow("qual-control-resume", description = "Live control restart Hello::Resume proof", root = [s])
EOF
    "${BIN_DIR}/kata" --api-url "$api_url" run "${WORK_ROOT}/packs/resume.star" --watch \
        >"${WORK_ROOT}/logs/resume-watch.out" 2>"${WORK_ROOT}/logs/resume-watch.err" &
    local watch_pid="$!"
    local start_deadline=$((SECONDS + 20))
    while (( SECONDS < start_deadline )); do
        local started_cnt
        started_cnt="$(sqlite3 "file:${WORK_ROOT}/control-data/operational.db?mode=ro" \
            "SELECT COUNT(*) FROM attempts WHERE stage_id = 'long_remote';" 2>/dev/null || echo 0)"
        if [[ "$started_cnt" -ge 1 ]]; then
            break
        fi
        sleep 0.5
    done
    sleep 2
    local old_ctrl_pid="$CTRL_PID"
    kill -KILL "$CTRL_PID" 2>/dev/null || true
    wait "$CTRL_PID" 2>/dev/null || true
    sleep 2
    start_control "phase4-resumed"
    local resume_deadline=$((SECONDS + 45))
    local resume_exec_id=""
    while (( SECONDS < resume_deadline )); do
        resume_exec_id="$("${BIN_DIR}/kata" --api-url "$api_url" --format json ps | jq -r '[(if type == "array" then . else .executions end)[] | select(.status == "completed" or .status == "Completed")][0].id' 2>/dev/null || echo "")"
        if [[ -n "$resume_exec_id" && "$resume_exec_id" != "$kvm_exec_id" && "$resume_exec_id" != "$fanout_exec_id" ]]; then
            break
        fi
        sleep 1
    done
    stop_pid "$watch_pid"
    local resume_attempts resume_worker resume_marker
    resume_attempts="$(sqlite3 "file:${WORK_ROOT}/control-data/operational.db?mode=ro" \
        "SELECT COUNT(*) FROM attempts WHERE stage_id = 'long_remote';")"
    resume_worker="$(sqlite3 "file:${WORK_ROOT}/control-data/operational.db?mode=ro" \
        "SELECT worker_id FROM attempts WHERE stage_id = 'long_remote' LIMIT 1;")"
    [[ "$resume_attempts" -eq 1 ]] || die "expected attempt_count == 1 across Hello::Resume, got ${resume_attempts}"
    resume_marker="$(grep -i -m3 -E 'resume|KATA_NODE_CONNECTED|KATA_NODE_RESUMED' "${WORK_ROOT}/logs/control-phase4-resumed.err" || true)"
    printf '  sigkill_pid=%s restarted_pid=%s exec_id=%s worker_id=%s attempt_count=%s\n' \
        "$old_ctrl_pid" "$CTRL_PID" "$resume_exec_id" "$resume_worker" "$resume_attempts"
    printf '  control_resume_log: %s\n' "$(printf '%s' "$resume_marker" | tr '\n' '; ')"
    log "Criterion 4 PASS: SIGKILL + restart of kata-control resumed remote ${KATA_QUAL_OCI_HOST} stage with attempt_count=1"

    log "=== Criterion 7 (multihost_live_cockpit_telemetry): timeline & diff REST API ==="
    local timeline_json diff_json
    timeline_json="$(curl -fsS "${api_url}/api/v1/executions/${fanout_exec_id}/timeline")"
    diff_json="$(curl -fsS "${api_url}/api/v1/executions/${fanout_exec_id}/diff")"
    printf '%s\n' "$timeline_json" | jq -e '.' >/dev/null
    printf '%s\n' "$diff_json" | jq -e '.' >/dev/null
    printf '  fanout_timeline_keys=%s diff_keys=%s\n' \
        "$(printf '%s\n' "$timeline_json" | jq -c 'keys')" \
        "$(printf '%s\n' "$diff_json" | jq -c 'keys')"
    log "Criterion 7 PASS: /timeline and /diff returned valid telemetry JSON for ${fanout_exec_id}"

    if [[ "$SKIP_MODELS" == "1" ]]; then
        log "Criteria 5 & 6 skipped (--skip-models)"
        return 0
    fi

    log "=== Criterion 5 (multihost_cloudflare_gateway_anthropic_api): live Cloudflare GatewayDO + remote KVM S4 Anthropic API ==="
    local cf_host cf_ctrl_id cf_worker_id gw_token
    cf_host="$(tr -d '\r\n' < "${HOME}/.config/kata/gateway-cf-hostname")"
    cf_ctrl_id="$(tr -d '\r\n' < "${HOME}/.config/kata/gateway-cf-access-control.id")"
    cf_worker_id="$(tr -d '\r\n' < "${HOME}/.config/kata/gateway-cf-access-worker.id")"
    gw_token="$(tr -d '\r\n' < "${HOME}/.config/kata/gateway-control.token")"
    local cf_gw_url="https://${cf_host}"

    # Verify zero local login directory on BOTH remote zero-credential workers.
    if ssh_run "$KATA_QUAL_KVM_HOST" "test -d \"\${HOME}/.config/kata/logins\"" >/dev/null 2>&1; then
        die "expected zero local ~/.config/kata/logins on remote zero-credential KVM worker ${KATA_QUAL_KVM_HOST}"
    fi
    if ssh_run "$KATA_QUAL_OCI_HOST" "test -d \"\${HOME}/.config/kata/logins\"" >/dev/null 2>&1; then
        die "expected zero local ~/.config/kata/logins on remote zero-credential OCI worker ${KATA_QUAL_OCI_HOST}"
    fi

    stop_pid "$CTRL_PID"
    ssh_run "$KATA_QUAL_OCI_HOST" "pkill -TERM -f 'node-tars0-oci' 2>/dev/null || true"
    ssh_run "$KATA_QUAL_KVM_HOST" "pkill -TERM -f 'node-tars3-kvm' 2>/dev/null || true"
    sleep 1
    start_control "phase5-cf" \
        --gateway-url "$cf_gw_url" \
        --gateway-control-token "$gw_token" \
        --gateway-cf-access-client-id "$cf_ctrl_id" \
        --gateway-cf-access-client-secret-file "${HOME}/.config/kata/gateway-cf-access-control.secret"

    scp -q "${SSH_OPTS[@]}" "${HOME}/.config/kata/gateway-cf-access-worker.secret" \
        "${KATA_QUAL_KVM_HOST}:${REMOTE_ROOT}/cf-worker.secret"
    ssh_run "$KATA_QUAL_KVM_HOST" "chmod 0600 '${REMOTE_ROOT}/cf-worker.secret'"
    start_remote_worker "$KATA_QUAL_KVM_HOST" "node-tars3-kvm" "microvm" \
        "KATA_GATEWAY_URL='${cf_gw_url}' KATA_FIRECRACKER_HARNESS_BIN='${REMOTE_ROOT}/bin/kata-harness'" \
        "--firecracker-provider-bin '${REMOTE_ROOT}/bin/kata-provider-firecracker' --firecracker-init-bin '${REMOTE_ROOT}/bin/kata-vm-init' --firecracker-toolhost-bin '${REMOTE_ROOT}/bin/kata-toolhost' --firecracker-harness-bin '${REMOTE_ROOT}/bin/kata-harness' --gateway-cf-access-client-id '${cf_worker_id}' --gateway-cf-access-client-secret-file '${REMOTE_ROOT}/cf-worker.secret'" \
        "worker-tars3-cf"
    local cf_w_deadline=$((SECONDS + 25))
    while (( SECONDS < cf_w_deadline )); do
        if curl -sS "${api_url}/api/v1/workers" | jq -e '[.[] | select(.alive == true and (.id | contains("tars3-kvm")))] | length >= 1' >/dev/null 2>&1; then
            break
        fi
        sleep 0.5
    done
    assert_remote_worker_zero_secrets "$KATA_QUAL_KVM_HOST" "node-tars3-kvm"

    cat > "${WORK_ROOT}/packs/cf_anthropic.star" <<'EOF'
_API_OUT = contract("anthropic_api_out", {
    "ok": field("bool"),
    "model": field("string"),
})
fc_ro = sandbox_profile(workspace = "ro", net = "offline", isolation = "microvm")
turn = stage(
    id = "anthropic_api_probe",
    agent = "anthropic_api",
    sandbox = fc_ro,
    reads = [],
    prompt = 'Reply with exactly the JSON {"ok": true, "model": "anthropic-api"} and nothing else. Do not call any tools.',
    produces = _API_OUT,
)
workflow("qual-cf-anthropic-api", description = "Live Cloudflare GatewayDO Firecracker KVM S4 Anthropic API proof", root = [turn])
EOF
    "${BIN_DIR}/kata" --api-url "$api_url" run "${WORK_ROOT}/packs/cf_anthropic.star" --watch \
        >"${WORK_ROOT}/logs/cf-anthropic.out" 2>"${WORK_ROOT}/logs/cf-anthropic.err"
    local cf_exec_id cf_marks_rows cf_slices_rows cf_marks cf_settled_marks cf_show cf_do_marks cf_worker
    cf_exec_id="$("${BIN_DIR}/kata" --api-url "$api_url" --format json ps | jq -r '[(if type == "array" then . else .executions end)[] | select(.status == "completed" or .status == "Completed")][0].id')"
    cf_show="$("${BIN_DIR}/kata" --api-url "$api_url" --format json run show "$cf_exec_id")"
    [[ "$cf_show" == *'"anthropic-api"'* ]] \
        || die "expected exact anthropic-api JSON output in cf_show: ${cf_show}"
    cf_worker="$(sqlite3 "file:${WORK_ROOT}/control-data/operational.db?mode=ro" \
        "SELECT worker_id FROM attempts WHERE stage_id = 'anthropic_api_probe' ORDER BY created_at_ms DESC LIMIT 1;")"
    [[ "$cf_worker" == *"tars3-kvm"* ]] \
        || die "expected Criterion 5 attempt to execute on tars3-kvm, got: ${cf_worker}"
    cf_marks="$(sqlite3 "file:${WORK_ROOT}/control-data/operational.db?mode=ro" \
        "SELECT COUNT(*) FROM adopted_gateway_marks;")"
    cf_settled_marks="$(sqlite3 "file:${WORK_ROOT}/control-data/operational.db?mode=ro" \
        "SELECT COUNT(*) FROM adopted_gateway_marks WHERE terminal_kind = 'completed' AND input_tokens > 0 AND output_tokens > 0;")"
    cf_marks_rows="$(sqlite3 "file:${WORK_ROOT}/control-data/operational.db?mode=ro" \
        "SELECT protocol, model, terminal_kind, delivered, input_tokens, output_tokens, cost_micros FROM adopted_gateway_marks;")"
    cf_slices_rows="$(sqlite3 "file:${WORK_ROOT}/control-data/operational.db?mode=ro" \
        "SELECT protocol, login_mode, status, spent_tokens, spent_cost_micros FROM gateway_slices;")"
    [[ "$cf_marks" -ge 1 && "$cf_settled_marks" -ge 1 ]] \
        || die "expected >=1 completed adopted_gateway_marks with input/output tokens > 0: ${cf_marks_rows}"
    local cf_ctrl_secret
    cf_ctrl_secret="$(tr -d '\r\n' < "${HOME}/.config/kata/gateway-cf-access-control.secret")"
    cf_do_marks="$(curl -fsS \
        -H "CF-Access-Client-Id: ${cf_ctrl_id}" \
        -H "CF-Access-Client-Secret: ${cf_ctrl_secret}" \
        -H "Authorization: Bearer ${gw_token}" \
        "${cf_gw_url}/control/v1/marks" | jq -c 'if type == "array" then length else (.marks // [] | length) end' 2>/dev/null || echo "?")"
    local cf_timeline
    cf_timeline="$(curl -fsS "${api_url}/api/v1/executions/${cf_exec_id}/timeline")"
    printf '%s\n' "$cf_timeline" | jq -e '.' >/dev/null
    printf '  cf_exec_id=%s worker_id=%s adopted_gateway_marks=%s cloudflare_do_marks_total=%s\n' \
        "$cf_exec_id" "$cf_worker" "$cf_marks" "$cf_do_marks"
    printf '  cf_response=%s\n' "$(printf '%s\n' "$cf_show" | jq -c '.stages // .outputs // .status')"
    printf '  adopted_marks: %s\n' "$cf_marks_rows"
    printf '  gateway_slices: %s\n' "$cf_slices_rows"
    printf '  cf_timeline_keys=%s\n' "$(printf '%s\n' "$cf_timeline" | jq -c 'keys')"
    log "Criterion 5 PASS: live Cloudflare GatewayDO Firecracker KVM S4 Anthropic API turn on ${KATA_QUAL_KVM_HOST} persisted adopted_gateway_marks & settled slice"

    local oauth_providers
    oauth_providers="$(resolve_oauth_providers)"
    log "=== Criterion 6 (multihost_local_gateway_oauth_subscriptions): kata-gateway (${KATA_QUAL_GATEWAY_HOST:-local}) + remote OCI S4 OAuth (${oauth_providers}) ==="
    stop_pid "$CTRL_PID"
    ssh_run "$KATA_QUAL_KVM_HOST" "pkill -TERM -f 'node-tars3-kvm' 2>/dev/null || true"
    ssh_run "$KATA_QUAL_OCI_HOST" "pkill -TERM -f 'node-tars0-oci' 2>/dev/null || true"
    sleep 1

    local oauth_gw_url oauth_gw_token
    oauth_gw_token="qual-oauth-gw-${RUN_ID}"
    if [[ -n "$KATA_QUAL_GATEWAY_HOST" ]]; then
        oauth_gw_url="$(start_remote_gateway "$KATA_QUAL_GATEWAY_HOST" "$oauth_gw_token" "$oauth_providers")"
        log "ephemeral remote kata-gateway ready on ${KATA_QUAL_GATEWAY_HOST} at ${oauth_gw_url}"
    else
        local local_gw_port local_gw_bind
        local_gw_port="$(pick_free_port)"
        local_gw_bind="${KATA_QUAL_CONTROL_IP}:${local_gw_port}"
        oauth_gw_url="http://${local_gw_bind}"
        mkdir -p "${WORK_ROOT}/gateway"
        env -u ANTHROPIC_API_KEY -u OPENAI_API_KEY -u GEMINI_API_KEY -u OPENROUTER_API_KEY \
            "${BIN_DIR}/kata-gateway" \
            --listen "$local_gw_bind" \
            --db "${WORK_ROOT}/gateway/gateway.db" \
            --identity-dir "${WORK_ROOT}/gateway-identity" \
            --login-dir "${HOME}/.config/kata/logins" \
            --control-token "$oauth_gw_token" \
            >"${WORK_ROOT}/logs/gateway.out" 2>"${WORK_ROOT}/logs/gateway.err" &
        LOCAL_PIDS+=("$!")
        sleep 2
        curl -fsS "${oauth_gw_url}/healthz" >/dev/null || die "local kata-gateway /healthz failed"
    fi

    start_control "phase6-oauth" \
        --gateway-url "$oauth_gw_url" \
        --gateway-control-token "$oauth_gw_token"
    start_remote_worker "$KATA_QUAL_OCI_HOST" "node-tars0-oci" "oci" \
        "KATA_GATEWAY_URL='${oauth_gw_url}' KATA_EXTERNAL_PROVIDER_STORE='${REMOTE_ROOT}/provider-store' KATA_EXTERNAL_EXECUTION_PROVIDER='youki' KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS='${addr_tars0}'" \
        "" "worker-tars0-oauth"
    local oauth_w_deadline=$((SECONDS + 20))
    while (( SECONDS < oauth_w_deadline )); do
        if curl -sS "${api_url}/api/v1/workers" | jq -e '[.[] | select(.alive == true and (.id | contains("tars0-oci")))] | length >= 1' >/dev/null 2>&1; then
            break
        fi
        sleep 0.5
    done
    assert_remote_worker_zero_secrets "$KATA_QUAL_OCI_HOST" "node-tars0-oci"

    local expected_oauth_turns=0
    if [[ ",${oauth_providers}," == *",claude,"* ]]; then
        cat > "${WORK_ROOT}/packs/claude_oauth.star" <<'EOF'
load("kata/std.star", "agent_stage")
_CLAUDE_OUT = contract("claude_oauth_out", {
    "ok": field("bool"),
    "mode": field("string"),
})
turn = agent_stage(
    id = "claude_oauth_probe",
    agent = "claude_oauth",
    writable = False,
    prompt = 'Reply with exactly the JSON {"ok": true, "mode": "claude-oauth"} and nothing else. Do not call any tools.',
    produces = _CLAUDE_OUT,
)
workflow("qual-claude-oauth", description = "Live Claude OAuth subscription proof", root = [turn])
EOF
        "${BIN_DIR}/kata" --api-url "$api_url" run "${WORK_ROOT}/packs/claude_oauth.star" --watch \
            >"${WORK_ROOT}/logs/claude-oauth.out" 2>"${WORK_ROOT}/logs/claude-oauth.err"
        local claude_exec_id claude_show
        claude_exec_id="$("${BIN_DIR}/kata" --api-url "$api_url" --format json ps | jq -r '[(if type == "array" then . else .executions end)[] | select(.status == "completed" or .status == "Completed")][0].id')"
        claude_show="$("${BIN_DIR}/kata" --api-url "$api_url" --format json run show "$claude_exec_id")"
        [[ "$claude_show" == *'"claude-oauth"'* ]] \
            || die "expected exact claude-oauth JSON output: ${claude_show}"
        printf '  claude_oauth_exec_id=%s response=%s\n' "$claude_exec_id" "$(printf '%s\n' "$claude_show" | jq -c '.stages // .outputs // .status')"
        expected_oauth_turns=$((expected_oauth_turns + 1))
    fi

    if [[ ",${oauth_providers}," == *",chatgpt,"* ]]; then
        cat > "${WORK_ROOT}/packs/chatgpt_oauth.star" <<'EOF'
load("kata/std.star", "agent_stage")
_CHATGPT_OUT = contract("chatgpt_oauth_out", {
    "ok": field("bool"),
    "mode": field("string"),
})
turn = agent_stage(
    id = "chatgpt_oauth_probe",
    agent = "chatgpt_oauth",
    writable = False,
    prompt = 'Reply with exactly the JSON {"ok": true, "mode": "chatgpt-oauth"} and nothing else. Do not call any tools.',
    produces = _CHATGPT_OUT,
)
workflow("qual-chatgpt-oauth", description = "Live ChatGPT OAuth subscription proof", root = [turn])
EOF
        "${BIN_DIR}/kata" --api-url "$api_url" run "${WORK_ROOT}/packs/chatgpt_oauth.star" --watch \
            >"${WORK_ROOT}/logs/chatgpt-oauth.out" 2>"${WORK_ROOT}/logs/chatgpt-oauth.err"
        local chatgpt_exec_id chatgpt_show chatgpt_worker
        chatgpt_exec_id="$("${BIN_DIR}/kata" --api-url "$api_url" --format json ps | jq -r '[(if type == "array" then . else .executions end)[] | select(.status == "completed" or .status == "Completed")][0].id')"
        chatgpt_show="$("${BIN_DIR}/kata" --api-url "$api_url" --format json run show "$chatgpt_exec_id")"
        [[ "$chatgpt_show" == *'"chatgpt-oauth"'* ]] \
            || die "expected exact chatgpt-oauth JSON output: ${chatgpt_show}"
        chatgpt_worker="$(sqlite3 "file:${WORK_ROOT}/control-data/operational.db?mode=ro" \
            "SELECT worker_id FROM attempts WHERE stage_id = 'chatgpt_oauth_probe' ORDER BY created_at_ms DESC LIMIT 1;")"
        [[ "$chatgpt_worker" == *"tars0-oci"* ]] \
            || die "expected ChatGPT OAuth attempt on tars0-oci, got: ${chatgpt_worker}"
        printf '  chatgpt_oauth_exec_id=%s worker_id=%s response=%s\n' \
            "$chatgpt_exec_id" "$chatgpt_worker" "$(printf '%s\n' "$chatgpt_show" | jq -c '.stages // .outputs // .status')"
        expected_oauth_turns=$((expected_oauth_turns + 1))
    fi

    local gw_marks gw_settled gw_marks_rows oauth_slices
    if [[ -n "$KATA_QUAL_GATEWAY_HOST" ]]; then
        local remote_gw_db="${REMOTE_ROOT}/gateway/data/gateway.db"
        gw_marks="$(ssh_run "$KATA_QUAL_GATEWAY_HOST" "sqlite3 'file:${remote_gw_db}?mode=ro' 'SELECT COUNT(*) FROM marks;'")"
        gw_settled="$(ssh_run "$KATA_QUAL_GATEWAY_HOST" "sqlite3 'file:${remote_gw_db}?mode=ro' \"SELECT COUNT(*) FROM marks WHERE terminal_kind = 'completed' AND input_tokens > 0 AND output_tokens > 0;\"")"
        gw_marks_rows="$(ssh_run "$KATA_QUAL_GATEWAY_HOST" "sqlite3 'file:${remote_gw_db}?mode=ro' 'SELECT protocol, model, terminal_kind, delivered, input_tokens, output_tokens FROM marks;'")"
    else
        gw_marks="$(sqlite3 "file:${WORK_ROOT}/gateway/gateway.db?mode=ro" "SELECT COUNT(*) FROM marks;")"
        gw_settled="$(sqlite3 "file:${WORK_ROOT}/gateway/gateway.db?mode=ro" \
            "SELECT COUNT(*) FROM marks WHERE terminal_kind = 'completed' AND input_tokens > 0 AND output_tokens > 0;")"
        gw_marks_rows="$(sqlite3 "file:${WORK_ROOT}/gateway/gateway.db?mode=ro" \
            "SELECT protocol, model, terminal_kind, delivered, input_tokens, output_tokens FROM marks;")"
    fi
    oauth_slices="$(sqlite3 "file:${WORK_ROOT}/control-data/operational.db?mode=ro" \
        "SELECT protocol, login_mode, status, spent_tokens FROM gateway_slices WHERE login_mode IN ('claude_oauth','chat_gpt_oauth');")"
    [[ "$gw_marks" -ge "$expected_oauth_turns" && "$gw_settled" -ge "$expected_oauth_turns" ]] \
        || die "expected >= ${expected_oauth_turns} completed marks with input/output tokens > 0 in gateway.db, got total=${gw_marks} settled=${gw_settled}: ${gw_marks_rows}"

    if [[ -n "$KATA_QUAL_GATEWAY_HOST" && -n "$pre_login_fingerprint" ]]; then
        local post_login_fingerprint
        post_login_fingerprint="$(
            for f in "${HOME}/.config/kata/logins/"*.json; do
                [[ -f "$f" ]] || continue
                printf '%s %s %s\n' "$(basename "$f")" "$(stat -c '%a' "$f")" "$(sha256sum "$f" | awk '{print $1}')"
            done
        )"
        [[ "$pre_login_fingerprint" == "$post_login_fingerprint" ]] \
            || die "local ~/.config/kata/logins/* was modified during remote --gateway-host run!"
    fi

    printf '  gateway_host=%s gateway_db_marks=%s settled_completed=%s\n' \
        "${KATA_QUAL_GATEWAY_HOST:-local}" "$gw_marks" "$gw_settled"
    printf '  marks_rows:\n%s\n' "$gw_marks_rows"
    printf '  oauth_slices:\n%s\n' "$oauth_slices"
    log "Criterion 6 PASS: live OAuth (${oauth_providers}) via ${KATA_QUAL_GATEWAY_HOST:-local} kata-gateway + remote ${KATA_QUAL_OCI_HOST} S4 harness recorded ${gw_settled} completed mark(s)"

    log "=== ALL 7 LIVE MULTI-HOST QUALIFICATION CRITERIA PASSED ==="
}

main() {
    parse_args "$@"
    case "$MODE" in
        dry-run) run_dry_run ;;
        self-test) run_self_test ;;
        live) run_live ;;
        *) die "unexpected mode: ${MODE}" ;;
    esac
}

main "$@"
