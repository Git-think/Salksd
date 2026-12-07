#!/bin/bash
# Real operation dispatch with simulated processes; no production commands.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT/lib/unbound-secure.sh"
TEST_ROOT=${SALKSD_WAKE_TEST_ROOT:-$(mktemp -d)}
WORKDIR="$TEST_ROOT/site/logs"; FILE_PATH="$TEST_ROOT/site/public_html"
SALKSD_STATE_DIR="$TEST_ROOT/state"
mkdir -p "$WORKDIR" "$FILE_PATH/.salksd-data"
secure_init
secure_process_count() { SALKSD_PROCESS_COUNT=7; }
load_config() { :; }
secure_core_pids() { [[ ! -f "$TEST_ROOT/alive" ]] || echo 99101; }
secure_start_worker() { : > "$TEST_ROOT/worker"; }
secure_backup() { echo 'ERROR: healthy core backed up' >&2; return 1; }
: > "$TEST_ROOT/alive"
secure_subscription_wake
[[ -f "$TEST_ROOT/alive" && -f "$TEST_ROOT/worker" && ! -d "$SECURE_STATE/operation.lock" ]]
secure_jq -e '.status=="ok"' "$FILE_PATH/.salksd-data/wake.json" >/dev/null
mkdir "$SECURE_STATE/operation.lock"
secure_subscription_wake
secure_jq -e '.status=="busy"' "$FILE_PATH/.salksd-data/wake.json" >/dev/null
rmdir "$SECURE_STATE/operation.lock"
rm "$TEST_ROOT/alive"
if secure_subscription_wake; then echo 'ERROR: initialized an absent identity'; exit 1; fi
secure_jq -e '.status=="failed"' "$FILE_PATH/.salksd-data/wake.json" >/dev/null
[[ ! -f "$SECURE_STATE/cert.pem" ]]
echo 'PASS: live core unchanged, missing worker restored, concurrent operation deferred, absent identity never initialized'

# Complete synthetic identity: exercise recovery dispatch and retain expired-user filtering.
for file in cert.pem private.key identity.json token; do printf 'fixture-only\n' > "$SECURE_STATE/$file"; done
secure_jq -n '{inbounds:[{type:"tuic",users:[{name:"owner"},{name:"expired"}]}]}' > "$SECURE_STATE/server.json"
CONFIG_FILE="$WORKDIR/unbound.conf"; UNBOUND_EXEC="$WORKDIR/unbound"
secure_backup() { SECURE_BACKUP="$TEST_ROOT/backup"; mkdir -p "$SECURE_BACKUP"; : > "$TEST_ROOT/backed-up"; }
secure_stop_workers() { :; }; secure_storage_migrate() { :; }; secure_restore_identity() { :; }
secure_validate_state() { :; }; secure_shares_init() { :; }; secure_prepare_certificate() { :; }
ensure_required_ports() { : > "$TEST_ROOT/ports-checked"; }
secure_shares_apply() {
    secure_jq '.inbounds[].users|=map(select(.name!="expired"))' "$1" > "$1.new" && mv "$1.new" "$1"
}
download_unbound_binary() { printf '#!/bin/sh\nexit 0\n' > "$UNBOUND_EXEC";chmod +x "$UNBOUND_EXEC"; }
secure_publish() { [[ "${FAIL_RECOVERY:-0}" == 0 ]]; }
secure_stop_managed() { :; }; secure_capture_config() { :; }; secure_write_keepalive() { :; }; secure_refresh_legacy() { :; }
secure_start_core() {
    [[ -f "$TEST_ROOT/backed-up" && -f "$TEST_ROOT/ports-checked" ]]
    secure_jq -e '.inbounds[0].users==[{name:"owner"}]' "$CONFIG_FILE" >/dev/null
    : > "$TEST_ROOT/alive"
}
secure_cleanup_runtime() { rm -f -- "$CONFIG_FILE" "$UNBOUND_EXEC"; }
secure_subscription_wake
[[ -f "$TEST_ROOT/alive" && -f "$TEST_ROOT/worker" && ! -f "$CONFIG_FILE" && ! -e "$SECURE_STATE/operation.lock" ]]
secure_jq -e '.status=="ok"' "$FILE_PATH/.salksd-data/wake.json" >/dev/null
rm "$TEST_ROOT/alive"
FAIL_RECOVERY=1
if secure_subscription_wake; then echo 'ERROR: recovery failure reported healthy'; exit 1; fi
[[ ! -f "$CONFIG_FILE" && ! -f "$UNBOUND_EXEC" && ! -d "$SECURE_STATE/operation.lock" ]]
secure_jq -e '.status=="failed"' "$FILE_PATH/.salksd-data/wake.json" >/dev/null
echo 'PASS: recovery uses backup, identity and account filter; failure releases lock and removes temporary runtime files'

secure_process_count() { SALKSD_PROCESS_COUNT=19; }
if secure_subscription_wake; then echo 'ERROR: high process count started recovery'; exit 1; fi
secure_jq -e '.reason=="process-limit" and .count==19' "$FILE_PATH/.salksd-data/launch-error.json" >/dev/null
[[ ! -f "$TEST_ROOT/alive" && ! -d "$SECURE_STATE/operation.lock" ]]
echo 'PASS: exhausted-account wake refuses work and persists a sanitized reason for the next subscription'
