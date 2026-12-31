#!/bin/bash
# Use the synthetic shares.sh fixture. Mock core processes and platform operations only.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT/lib/unbound-secure.sh"
secure_process_count() { SALKSD_PROCESS_COUNT=7; }
fixture=$1
suite=$(mktemp -d "$fixture/renewal-ops.XXXXXX")
for action in share-renew share-restore; do
for phase in preflight publish missing-entry success; do (
    suite="$suite/$action"
    WORKDIR="$suite/$phase/site/logs"; FILE_PATH="${WORKDIR%/*}/public_html"
    SALKSD_STATE_DIR="$suite/$phase/state"
    mkdir -p "$WORKDIR" "$FILE_PATH/.salksd-data"; cd "$WORKDIR"; secure_init
    CONFIG_FILE=./unbound.conf; UNBOUND_EXEC=./unbound; TLS_SERVER_NAME=api.fixture.example.test
    cp "$fixture/state/"{server.json,cert.pem,private.key} "$SECURE_STATE/"
    cp "$fixture/state/before-reactivation.json" "$SECURE_STATE/shares.json"
    idx=0
    if [[ "$action" == share-restore ]]; then idx=1; fi
    secure_jq --argjson i "$idx" '.[$i] | {share_id:.id,previous_expiry:.expires_at,duration:600} +
        (if $i==1 then {previous_revoked_at:.revoked_at} else {} end)' "$SECURE_STATE/shares.json" > request.json
    secure_store "$fixture/site/public_html/.salksd-data/bundle.json" "$FILE_PATH/.salksd-data/bundle.json"
    printf 'old-generation\n' > "$SECURE_STATE/current"
    devil() { :; }; load_config() { :; }; secure_storage_migrate() { :; }
    secure_restore_identity() { :; }; secure_validate_state() { :; }; secure_write_keepalive() { :; }
    secure_core_pids() { :; }; secure_stop_managed() { :; }; secure_stop_workers() { :; }; secure_start_worker() { :; }
    download_unbound_binary() { printf '#!/bin/sh\nexit 0\n' > "$UNBOUND_EXEC" && chmod +x "$UNBOUND_EXEC"; }
    secure_publish() {
        if [[ "${SALKSD_STAGE_ONLY:-0}" == 1 ]]; then [[ "$phase" != preflight ]]; return; fi
        # Simulate failure after the HTTP bundle was committed, then a second publication
        # failure during recovery. The previous public bytes must still be served.
        if [[ "$(cat "$SECURE_STATE/current")" == old-generation && ! -e attempted ]]; then
            : > attempted
            printf 'new-generation\n' > "$SECURE_STATE/current"
            local hash
            hash=$(secure_jq -j --argjson i "$idx" '.[$i].token' "$SECURE_STATE/shares.json" | openssl dgst -sha256 -r)
            secure_jq --arg key "${hash%% *}" --arg phase "$phase" --argjson i "$idx" '{share_index:map({id,expires_at,revoked_at}),
              shares:(if $phase=="missing-entry" then {} else {($key):{expires_at:.[$i].expires_at}} end)}' \
                "$SECURE_STATE/shares.json" | secure_store_stream "$FILE_PATH/.salksd-data/bundle.json"
        fi
        [[ "$phase" != publish ]]
    }
    secure_refresh_legacy() { :; }
    secure_capture_config() { secure_store "$1" "$SECURE_STATE/server.json"; }
    ps() { printf 'fixture pid start\n'; }; sleep() { :; }; nohup() { :; }; kill() { [[ "$1" == -0 ]]; }
    secure_start_core() {
        secure_shares_apply "$CONFIG_FILE" && secure_share_lease 777 && secure_store "$CONFIG_FILE" "$SECURE_STATE/test-core.json"
    }
    if secure_operation "--$action" all "$WORKDIR/request.json"; then
        [[ "$phase" == success ]]
        secure_jq -e --argjson i "$idx" --slurpfile ledger "$SECURE_STATE/shares.json" '.deadline==$ledger[0][$i].expires_at and .deadline>now' "$SECURE_STATE/core-lease" >/dev/null
        secure_jq -e 'all(.inbounds[]; (.users|length)==2)' "$SECURE_STATE/test-core.json" >/dev/null
    else
        [[ "$phase" != success ]]
        saved=$(cat "$SECURE_STATE/last-backup")
        cmp <(secure_read "$SECURE_STATE/shares.json") <(secure_read "$saved/shares.json")
        cmp <(secure_read "$FILE_PATH/.salksd-data/bundle.json") <(secure_read "$fixture/site/public_html/.salksd-data/bundle.json")
        [[ "$(cat "$SECURE_STATE/current")" == old-generation ]]
        if [[ "$phase" != preflight ]]; then
            [[ -f attempted ]]
            secure_jq -e 'all(.inbounds[]; (.users|length)==1)' "$SECURE_STATE/test-core.json" >/dev/null
            secure_jq -e '.deadline==0' "$SECURE_STATE/core-lease" >/dev/null
        fi
    fi
    [[ ! -e "$CONFIG_FILE" && ! -e "$UNBOUND_EXEC" && ! -e private.key && ! -e cert.pem && ! -d "$SECURE_STATE/operation.lock" ]]
    echo "PASS: $action transaction $phase, account state, lease and runtime cleanup"
); done
done
