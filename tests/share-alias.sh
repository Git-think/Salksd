#!/bin/bash
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT/lib/unbound-secure.sh"
TEST_ROOT=$(mktemp -d)
WORKDIR="$TEST_ROOT/site/logs"; FILE_PATH="$TEST_ROOT/site/public_html"
SALKSD_STATE_DIR="$TEST_ROOT/state"; mkdir -p "$WORKDIR" "$FILE_PATH"
secure_init; secure_tokens; secure_shares_init; secure_retired_init
request="$TEST_ROOT/request"
secure_jq -n '{id:("a"*32),label:"phone",duration:3600,alias:"friends-phone-2026"}' > "$request"
secure_share_edit --share-create "$request"
secure_jq -e 'length==1 and .[0].token=="friends-phone-2026"' "$SECURE_STATE/shares.json" >/dev/null
before=$(secure_read "$SECURE_STATE/shares.json")
for alias in friends-phone-2026 short a/bad/path "$(secure_read "$SECURE_STATE/token")"; do
    secure_jq -n --arg alias "$alias" '{id:("b"*32),label:"other",duration:3600,alias:$alias}' > "$request"
    if secure_share_edit --share-create "$request"; then exit 1; fi
    [[ "$(secure_read "$SECURE_STATE/shares.json")" == "$before" ]]
done
secure_jq '.[0]|{share_id:.id,previous_expiry:.expires_at,duration:60}' "$SECURE_STATE/shares.json" > "$request"
secure_share_edit --share-renew "$request"
secure_jq -e '.[0].token=="friends-phone-2026"' "$SECURE_STATE/shares.json" >/dev/null
secure_share_edit --share-revoke "$request"
secure_jq '.[0]|{share_id:.id,previous_expiry:.expires_at,previous_revoked_at:.revoked_at,duration:60}' "$SECURE_STATE/shares.json" > "$request"
secure_share_edit --share-restore "$request"
secure_jq -e '.[0].token=="friends-phone-2026" and .[0].revoked_at==0' "$SECURE_STATE/shares.json" >/dev/null
hash=$(printf retired-alias-2026 | openssl dgst -sha256 -r | awk '{print $1}')
secure_jq -n --arg hash "$hash" '[{id:("c"*32),token_hash:$hash}]' > "$SECURE_STATE/share-retired.json"
secure_jq -n '{id:("b"*32),label:"other",duration:3600,alias:"retired-alias-2026"}' > "$request"
if secure_share_edit --share-create "$request"; then exit 1; fi
secure_jq -n '{id:("b"*32),label:"random",duration:3600}' > "$request"
secure_share_edit --share-create "$request"
secure_jq -e '.[1].token|test("^[A-Za-z0-9_-]{8}$")' "$SECURE_STATE/shares.json" >/dev/null
echo 'PASS: custom path, collision/owner/retired rejection, renewal stability, random default'
