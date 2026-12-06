#!/usr/bin/env bash
# Helper script for `.github/workflows/deploy.yml`:
#   prepare-ssh       Write restricted SSH key + known_hosts into WORK_DIR
#   resolve-context   Derive/verify ContractId and determine next web-container version
#   package-and-sign  Prune stale assets, write version.txt, tar.xz, sign, pack webapp.state
#   publish-and-verify Publish webapp.state via short-lived Oracle SSH tunnel and verify /version.txt
#   cleanup           Securely remove temporary signing and SSH key material

set -euo pipefail

SUBCOMMAND="${1:-}"
WORK_DIR="${WORK_DIR:-${RUNNER_TEMP:-/tmp}/fora-deploy}"
LOCAL_TUNNEL_PORT="${LOCAL_TUNNEL_PORT:-17509}"
REMOTE_API_PORT="${FORA_ORACLE_REMOTE_PORT:-7509}"
FDEV_BIN="${FDEV_BIN:-fdev}"
WEB_CONTAINER_TOOL_BIN="${WEB_CONTAINER_TOOL_BIN:-web-container-tool}"
SSH_PID=""

log() {
    printf '[ci-deploy] %s\n' "$*" >&2
}

die() {
    printf '[ci-deploy] ERROR: %s\n' "$*" >&2
    exit 1
}

validate_ssh_inputs() {
    local host="${FORA_ORACLE_HOST:-}"
    local user="${FORA_ORACLE_USER:-ubuntu}"
    local port="${REMOTE_API_PORT:-7509}"

    [[ -n "$host" ]] || die "FORA_ORACLE_HOST secret is required."
    [[ -n "$user" ]] || die "FORA_ORACLE_USER must not be empty."

    if [[ "$host" =~ [^A-Za-z0-9._:-] ]]; then
        die "FORA_ORACLE_HOST contains invalid characters."
    fi
    if [[ "$user" =~ [^A-Za-z0-9._-] ]]; then
        die "FORA_ORACLE_USER contains invalid characters."
    fi
    if [[ ! "$port" =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
        die "FORA_ORACLE_REMOTE_PORT must be an integer between 1 and 65535 (got '$port')."
    fi
}

ssh_common_args() {
    local key_path="$WORK_DIR/ssh/id_oracle"
    local known_hosts="$WORK_DIR/ssh/known_hosts"
    [[ -f "$key_path" ]] || die "Missing SSH key at $key_path (run prepare-ssh first)."
    [[ -f "$known_hosts" ]] || die "Missing known_hosts at $known_hosts (run prepare-ssh first)."
    printf '%s\0' \
        -i "$key_path" \
        -o "IdentitiesOnly=yes" \
        -o "BatchMode=yes" \
        -o "StrictHostKeyChecking=yes" \
        -o "UserKnownHostsFile=$known_hosts" \
        -o "ConnectTimeout=15" \
        -o "ServerAliveInterval=20" \
        -o "ServerAliveCountMax=3"
}

close_tunnel() {
    if [[ -n "$SSH_PID" ]] && kill -0 "$SSH_PID" 2>/dev/null; then
        kill "$SSH_PID" 2>/dev/null || true
        wait "$SSH_PID" 2>/dev/null || true
        SSH_PID=""
    fi
}

open_tunnel() {
    validate_ssh_inputs
    local host="$FORA_ORACLE_HOST"
    local user="${FORA_ORACLE_USER:-ubuntu}"

    local -a opts=()
    mapfile -d '' -t opts < <(ssh_common_args)

    log "Opening short-lived SSH tunnel 127.0.0.1:${LOCAL_TUNNEL_PORT} -> 127.0.0.1:${REMOTE_API_PORT} on ${user}@${host}..."
    ssh -N \
        "${opts[@]}" \
        -o "ExitOnForwardFailure=yes" \
        -L "127.0.0.1:${LOCAL_TUNNEL_PORT}:127.0.0.1:${REMOTE_API_PORT}" \
        -- "${user}@${host}" &
    SSH_PID=$!
    trap close_tunnel EXIT

    local i
    for i in $(seq 1 50); do
        if ! kill -0 "$SSH_PID" 2>/dev/null; then
            wait "$SSH_PID" || true
            SSH_PID=""
            die "SSH tunnel exited prematurely."
        fi
        if python3 - "$LOCAL_TUNNEL_PORT" <<'PY'
import socket, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(0.5)
try:
    s.connect(("127.0.0.1", port))
except OSError:
    sys.exit(1)
finally:
    s.close()
PY
        then
            log "SSH tunnel is ready on 127.0.0.1:${LOCAL_TUNNEL_PORT}."
            return 0
        fi
        sleep 0.3
    done

    die "Timed out waiting for SSH tunnel on 127.0.0.1:${LOCAL_TUNNEL_PORT}."
}

fetch_live_version() {
    local contract_id="$1"
    local max_attempts="${2:-5}"
    local delay_secs="${3:-2}"
    local attempt ts body

    for attempt in $(seq 1 "$max_attempts"); do
        ts="$(date +%s)"
        body="$(curl -fsS --max-time 15 "http://127.0.0.1:${LOCAL_TUNNEL_PORT}/v1/contract/web/${contract_id}/version.txt?t=${ts}" 2>/dev/null | tr -d '[:space:]' || true)"
        if [[ "$body" =~ ^[1-9][0-9]*$ ]]; then
            printf '%s\n' "$body"
            return 0
        fi
        if (( attempt < max_attempts )); then
            sleep "$delay_secs"
        fi
    done
    return 1
}

cmd_prepare_ssh() {
    validate_ssh_inputs
    [[ -n "${FORA_ORACLE_SSH_KEY:-}" ]] || die "FORA_ORACLE_SSH_KEY secret is required."
    [[ -n "${FORA_ORACLE_HOST_KEY:-}" ]] || die "FORA_ORACLE_HOST_KEY secret is required (output of 'ssh-keyscan -H <host>')."

    mkdir -p "$WORK_DIR/ssh"
    chmod 700 "$WORK_DIR" "$WORK_DIR/ssh"

    local key_path="$WORK_DIR/ssh/id_oracle"
    local known_hosts="$WORK_DIR/ssh/known_hosts"

    umask 077
    printf '%s\n' "$FORA_ORACLE_SSH_KEY" > "$key_path"
    chmod 600 "$key_path"

    printf '%s\n' "$FORA_ORACLE_HOST_KEY" > "$known_hosts"
    chmod 600 "$known_hosts"

    log "SSH credentials and known_hosts prepared in $WORK_DIR/ssh."
}

cmd_resolve_context() {
    [[ -n "${FORA_WEB_CONTAINER_KEYS_TOML:-}" ]] || die "FORA_WEB_CONTAINER_KEYS_TOML secret is required."
    mkdir -p "$WORK_DIR"
    chmod 700 "$WORK_DIR"

    local key_file="$WORK_DIR/web-container-keys.toml"
    local dummy_in="$WORK_DIR/.dummy-empty"
    local dummy_meta="$WORK_DIR/.dummy.metadata"
    local derived_params="$WORK_DIR/derived.parameters"
    local params_file="$WORK_DIR/webapp.parameters"
    local wasm_file="$WORK_DIR/web.contract.wasm"

    umask 077
    printf '%s\n' "$FORA_WEB_CONTAINER_KEYS_TOML" > "$key_file"
    chmod 600 "$key_file"

    # Derive the 32-byte Ed25519 verifying key directly via web-container-tool
    # (supports plain base58 and river:v1:sk: prefixed keys identically to deploy-fast.ps1).
    : > "$dummy_in"
    "$WEB_CONTAINER_TOOL_BIN" sign \
        --input "$dummy_in" \
        --output "$dummy_meta" \
        --parameters "$derived_params" \
        --version 1 \
        --key-file "$key_file" >/dev/null
    rm -f "$dummy_in" "$dummy_meta"

    local derived_size
    derived_size="$(wc -c < "$derived_params" | tr -d '[:space:]')"
    [[ "$derived_size" == "32" ]] || die "Expected 32-byte derived parameters, got $derived_size bytes."

    if [[ -n "${FORA_WEBAPP_PARAMETERS_B64:-}" ]]; then
        printf '%s' "$FORA_WEBAPP_PARAMETERS_B64" | tr -d '[:space:]' | base64 -d > "$params_file"
        python3 - "$params_file" "$derived_params" <<'PY'
import pathlib, sys
params = pathlib.Path(sys.argv[1]).read_bytes()
derived = pathlib.Path(sys.argv[2]).read_bytes()
if len(params) < 32:
    sys.exit(f"FORA_WEBAPP_PARAMETERS_B64 decoded to {len(params)} bytes (< 32).")
if params[:32] != derived:
    sys.exit("First 32 bytes of FORA_WEBAPP_PARAMETERS_B64 do not match FORA_WEB_CONTAINER_KEYS_TOML verifying key.")
PY
        log "Using custom webapp.parameters ($(wc -c < "$params_file" | tr -d '[:space:]') bytes; verifying key prefix verified)."
    else
        cp "$derived_params" "$params_file"
    fi

    # Obtain the public web.contract.wasm (never rebuilt here so ContractId stays identical).
    if [[ -n "${FORA_WEB_CONTRACT_WASM_URL:-}" ]]; then
        log "Downloading web.contract.wasm from FORA_WEB_CONTRACT_WASM_URL..."
        curl -fsSL --max-time 60 -o "$wasm_file" "$FORA_WEB_CONTRACT_WASM_URL"
        if [[ -n "${FORA_WEB_CONTRACT_WASM_SHA256:-}" ]]; then
            local actual_sha expected_sha
            actual_sha="$(sha256sum "$wasm_file" | awk '{print $1}')"
            expected_sha="$(printf '%s' "$FORA_WEB_CONTRACT_WASM_SHA256" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
            [[ "$actual_sha" == "$expected_sha" ]] || die "web.contract.wasm SHA-256 mismatch: got $actual_sha, expected $expected_sha."
            log "Verified web.contract.wasm SHA-256 ($actual_sha)."
        fi
    else
        validate_ssh_inputs
        local remote_wasm="${FORA_ORACLE_CONTRACT_WASM_PATH:-.config/fora/web.contract.wasm}"
        if [[ "$remote_wasm" =~ [^A-Za-z0-9._/~-] ]]; then
            die "FORA_ORACLE_CONTRACT_WASM_PATH contains invalid characters."
        fi
        local -a opts=()
        mapfile -d '' -t opts < <(ssh_common_args)
        log "Fetching web.contract.wasm from ${FORA_ORACLE_USER:-ubuntu}@${FORA_ORACLE_HOST}:${remote_wasm}..."
        scp "${opts[@]}" -- "${FORA_ORACLE_USER:-ubuntu}@${FORA_ORACLE_HOST}:${remote_wasm}" "$wasm_file"
    fi

    [[ -s "$wasm_file" ]] || die "web.contract.wasm is missing or empty."

    local contract_id
    contract_id="$("$FDEV_BIN" get-contract-id --code "$wasm_file" --parameters "$params_file" | tr -d '[:space:]')"
    [[ -n "$contract_id" ]] || die "fdev get-contract-id returned an empty contract ID."
    log "Resolved web-container ContractId: $contract_id"

    if [[ -n "${FORA_EXPECTED_CONTRACT_ID:-}" ]]; then
        local expected_id
        expected_id="$(printf '%s' "$FORA_EXPECTED_CONTRACT_ID" | tr -d '[:space:]')"
        if [[ "$contract_id" != "$expected_id" ]]; then
            die "ContractId mismatch! Derived '$contract_id', expected '$expected_id'. Refusing to deploy."
        fi
        log "ContractId matches FORA_EXPECTED_CONTRACT_ID."
    fi

    open_tunnel
    local live_version=""
    if live_version="$(fetch_live_version "$contract_id" 5 2)"; then
        log "Live /version.txt on Oracle node: v${live_version}"
    else
        log "Could not read live /version.txt from Oracle node (contract may not be cached on node yet)."
        live_version=""
    fi
    close_tunnel

    local explicit="${INPUT_VERSION:-}"
    explicit="$(printf '%s' "$explicit" | tr -d '[:space:]')"
    local chosen_version=""

    if [[ -n "$explicit" ]]; then
        [[ "$explicit" =~ ^[1-9][0-9]*$ ]] || die "Input 'version' must be a positive integer (got '$explicit')."
        if [[ -n "$live_version" ]] && (( explicit <= live_version )); then
            die "Requested version $explicit is not greater than live version $live_version."
        fi
        chosen_version="$explicit"
    else
        if [[ -z "$live_version" ]]; then
            die "Cannot auto-increment version because live /version.txt could not be read. Re-run with an explicit 'version' input."
        fi
        chosen_version="$((live_version + 1))"
    fi

    log "Selected deploy version: v${chosen_version}"

    if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
        {
            printf 'contract_id=%s\n' "$contract_id"
            printf 'version=%s\n' "$chosen_version"
            printf 'live_version=%s\n' "${live_version:-unknown}"
        } >> "$GITHUB_OUTPUT"
    else
        printf 'contract_id=%s\nversion=%s\nlive_version=%s\n' "$contract_id" "$chosen_version" "${live_version:-unknown}"
    fi
}

prune_stale_assets() {
    local public_dir="$1"
    python3 - "$public_dir" <<'PY'
import pathlib, re, sys

public_dir = pathlib.Path(sys.argv[1])
assets_dir = public_dir / "assets"
index_path = public_dir / "index.html"

if not index_path.is_file() or not assets_dir.is_dir():
    sys.exit(0)

index_html = index_path.read_text(encoding="utf-8", errors="ignore")
js_match = re.search(r"assets/(fora-ui-[A-Za-z0-9_-]+\.js)", index_html)
css_match = re.search(r"assets/(styles-[A-Za-z0-9_-]+\.css)", index_html)

current_js = js_match.group(1) if js_match else None
current_css = css_match.group(1) if css_match else None
current_wasm = None

if current_js:
    js_path = assets_dir / current_js
    if js_path.is_file():
        js_text = js_path.read_text(encoding="utf-8", errors="ignore")
        wasm_match = re.search(r"fora-ui_bg-[A-Za-z0-9_-]+\.wasm", js_text)
        if wasm_match:
            current_wasm = wasm_match.group(0)

removed = 0
freed = 0
for entry in assets_dir.iterdir():
    if not entry.is_file():
        continue
    name = entry.name
    is_stale = (
        (current_js and name.startswith("fora-ui-") and name.endswith(".js") and name != current_js)
        or (current_wasm and name.startswith("fora-ui_bg-") and name.endswith(".wasm") and name != current_wasm)
        or (current_css and name.startswith("styles-") and name.endswith(".css") and name != current_css)
    )
    if is_stale:
        freed += entry.stat().st_size
        entry.unlink()
        removed += 1

if removed:
    print(f"[ci-deploy] Pruned {removed} stale asset file(s) ({freed / (1024 * 1024):.1f} MiB).", file=sys.stderr)
PY
}

pack_web_container_state() {
    local metadata_path="$1"
    local archive_path="$2"
    local state_path="$3"

    python3 - "$metadata_path" "$archive_path" "$state_path" <<'PY'
import pathlib, struct, sys

MAX_METADATA_SIZE = 1024
MAX_WEB_SIZE = 100 * 1024 * 1024

meta = pathlib.Path(sys.argv[1]).read_bytes()
web = pathlib.Path(sys.argv[2]).read_bytes()
out = pathlib.Path(sys.argv[3])

if not (0 < len(meta) <= MAX_METADATA_SIZE):
    sys.exit(f"Invalid metadata length: {len(meta)} bytes (must be 1..={MAX_METADATA_SIZE}).")
if not (0 < len(web) <= MAX_WEB_SIZE):
    sys.exit(f"Invalid archive length: {len(web)} bytes (must be 1..={MAX_WEB_SIZE}).")

payload = struct.pack(">Q", len(meta)) + meta + struct.pack(">Q", len(web)) + web
out.write_bytes(payload)

# Structural self-check matching web-container-contract::validate_state
written = out.read_bytes()
m_len = struct.unpack(">Q", written[0:8])[0]
w_len = struct.unpack(">Q", written[8 + m_len : 16 + m_len])[0]
assert m_len == len(meta), "metadata length header mismatch"
assert w_len == len(web), "archive length header mismatch"
assert len(written) == 16 + m_len + w_len, "total state length mismatch"
print(f"[ci-deploy] Packed webapp.state: {len(written)} bytes (metadata={m_len} B, archive={w_len / (1024 * 1024):.2f} MiB).", file=sys.stderr)
PY
}

cmd_package_and_sign() {
    local version="${VERSION:-}"
    local profile="${BUILD_PROFILE:-release}"
    local public_dir="${PUBLIC_DIR:-}"

    [[ "$version" =~ ^[1-9][0-9]*$ ]] || die "VERSION must be a positive integer (got '$version')."

    if [[ -z "$public_dir" ]]; then
        public_dir="$(find "target/dx/fora-ui/${profile}" -type d -name public -exec test -f '{}/index.html' ';' -print 2>/dev/null | head -n 1 || true)"
    fi
    if [[ -z "$public_dir" ]]; then
        public_dir="$(find target/dx/fora-ui -type d -name public -exec test -f '{}/index.html' ';' -print 2>/dev/null | head -n 1 || true)"
    fi
    [[ -n "$public_dir" && -f "$public_dir/index.html" ]] || die "Could not locate built Dioxus public directory under target/dx/fora-ui."
    log "Packaging bundle from $public_dir"

    prune_stale_assets "$public_dir"

    # Guard: ensure every committed lazy-loaded WASM in ui/public/contracts/ was bundled.
    local expected_wasms bundled_wasms
    expected_wasms="$(find ui/public/contracts -maxdepth 1 -type f -name '*.wasm' -printf '%f\n' 2>/dev/null | LC_ALL=C sort)"
    bundled_wasms="$(find "$public_dir/contracts" -maxdepth 1 -type f -name '*.wasm' -printf '%f\n' 2>/dev/null | LC_ALL=C sort)"
    [[ -n "$expected_wasms" ]] || die "No committed WASMs found in ui/public/contracts/."
    if [[ "$bundled_wasms" != "$expected_wasms" ]]; then
        die "Bundled WASMs in $public_dir/contracts do not match ui/public/contracts/."
    fi

    # Publish version.txt (ASCII, no trailing newline) matching deploy-fast.ps1.
    printf '%s' "$version" > "$public_dir/version.txt"

    local archive="$WORK_DIR/webapp.bootstrap.tar.xz"
    local metadata="$WORK_DIR/webapp.metadata"
    local signed_params="$WORK_DIR/signed.parameters"
    local derived_params="$WORK_DIR/derived.parameters"
    local key_file="$WORK_DIR/web-container-keys.toml"
    local state="$WORK_DIR/webapp.state"

    rm -f "$archive" "$metadata" "$signed_params" "$state"

    local -a items=()
    mapfile -d '' -t items < <(find "$public_dir" -mindepth 1 -maxdepth 1 -printf '%f\0' | LC_ALL=C sort -z)
    (( ${#items[@]} > 0 )) || die "Public directory $public_dir is empty."

    local xz_opt="-6 -T0"
    if [[ "$profile" == "release-fast" ]]; then
        xz_opt="-1 -T0"
    fi
    log "Creating $archive (XZ_OPT='$xz_opt')..."
    XZ_OPT="$xz_opt" tar -cJf "$archive" -C "$public_dir" -- "${items[@]}"

    log "Signing web container for version v${version}..."
    PROJECT_ID="fora" "$WEB_CONTAINER_TOOL_BIN" sign \
        --input "$archive" \
        --output "$metadata" \
        --parameters "$signed_params" \
        --version "$version" \
        --key-file "$key_file"

    cmp -s "$signed_params" "$derived_params" || die "Signed parameters diverged from previously derived verifying key."

    pack_web_container_state "$metadata" "$archive" "$state"

    if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
        local archive_bytes state_bytes
        archive_bytes="$(wc -c < "$archive" | tr -d '[:space:]')"
        state_bytes="$(wc -c < "$state" | tr -d '[:space:]')"
        {
            printf 'archive_bytes=%s\n' "$archive_bytes"
            printf 'state_bytes=%s\n' "$state_bytes"
        } >> "$GITHUB_OUTPUT"
    fi
}

cmd_publish_and_verify() {
    local contract_id="${CONTRACT_ID:-}"
    local version="${VERSION:-}"
    local dry_run="${DRY_RUN:-false}"

    [[ -n "$contract_id" ]] || die "CONTRACT_ID is required."
    [[ "$version" =~ ^[1-9][0-9]*$ ]] || die "VERSION must be a positive integer."

    local wasm_file="$WORK_DIR/web.contract.wasm"
    local params_file="$WORK_DIR/webapp.parameters"
    local state_file="$WORK_DIR/webapp.state"

    [[ -s "$wasm_file" ]] || die "Missing $wasm_file."
    [[ -s "$params_file" ]] || die "Missing $params_file."
    [[ -s "$state_file" ]] || die "Missing $state_file."

    if [[ "$dry_run" == "true" ]]; then
        log "DRY RUN enabled: built, signed, and packed webapp.state for ${contract_id} v${version}; skipping fdev publish."
        return 0
    fi

    open_tunnel

    log "Publishing v${version} to ${contract_id} via Oracle tunnel (port ${LOCAL_TUNNEL_PORT})..."
    "$FDEV_BIN" \
        --address 127.0.0.1 \
        --port "$LOCAL_TUNNEL_PORT" \
        publish \
        --code "$wasm_file" \
        --parameters "$params_file" \
        contract \
        --state "$state_file"

    log "Verifying live /version.txt on Oracle node matches v${version}..."
    local attempt observed=""
    for attempt in $(seq 1 20); do
        observed="$(fetch_live_version "$contract_id" 1 0 || true)"
        if [[ "$observed" == "$version" ]]; then
            log "Verified live /version.txt == v${observed}!"
            close_tunnel
            return 0
        fi
        log "Waiting for live /version.txt to update (attempt ${attempt}/20, observed='${observed:-none}')..."
        sleep 3
    done

    close_tunnel
    die "Published v${version}, but live /version.txt did not converge within 60s (last observed: '${observed:-none}')."
}

cmd_cleanup() {
    if [[ -d "$WORK_DIR" ]]; then
        local secret_file
        for secret_file in "$WORK_DIR/web-container-keys.toml" "$WORK_DIR/ssh/id_oracle"; do
            if [[ -f "$secret_file" ]]; then
                if command -v shred >/dev/null 2>&1; then
                    shred -u "$secret_file" 2>/dev/null || rm -f "$secret_file"
                else
                    rm -f "$secret_file"
                fi
            fi
        done
        rm -rf "$WORK_DIR"
        log "Cleaned up temporary deploy directory $WORK_DIR."
    fi
}

case "$SUBCOMMAND" in
    prepare-ssh)
        cmd_prepare_ssh
        ;;
    resolve-context)
        cmd_resolve_context
        ;;
    package-and-sign)
        cmd_package_and_sign
        ;;
    publish-and-verify)
        cmd_publish_and_verify
        ;;
    cleanup)
        cmd_cleanup
        ;;
    *)
        die "Usage: $0 {prepare-ssh|resolve-context|package-and-sign|publish-and-verify|cleanup}"
        ;;
esac
