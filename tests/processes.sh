#!/bin/bash
# Synthetic process tables/signals only. Never starts a bomb or signals real processes.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT/lib/unbound-process.sh"
TEST_ROOT=$(mktemp -d)
FILE_PATH="$TEST_ROOT/site"; WORKDIR="$TEST_ROOT/logs"; SECURE_STATE="$TEST_ROOT/state"
mkdir -p "$FILE_PATH/.salksd-data" "$WORKDIR" "$SECURE_STATE"
MOCK_COUNT=12
ps() {
    [[ "${MOCK_PS_FAIL:-0}" == 0 ]] || return 1
    local i
    for ((i=1;i<=MOCK_COUNT;i++)); do printf '%s\n' "$i"; done
}
secure_process_guard 5
MOCK_COUNT=13
if secure_process_guard 5; then exit 1; fi
MOCK_COUNT=15;secure_process_guard 2
for MOCK_COUNT in 16 19 20; do if secure_process_guard 2; then exit 1; fi; done
MOCK_PS_FAIL=1
if secure_process_guard 1; then exit 1; fi
grep -q 'process-count' "$FILE_PATH/.salksd-data/launch-error.json"
echo 'PASS: account-wide admission boundaries, SSH reserve and unknown-count refusal'

rescue_pid=$BASHPID
secure_rescue_rows() {
    [[ "${MOCK_SNAPSHOT_FAIL:-0}" == 0 ]] || return 1
    printf '%s 1 bash Mon Dec 7 01:02:03 2026 /bin/bash %s/unbound_start.sh\n' "$rescue_pid" "$WORKDIR"
    printf '99101 1 sshd-session Mon Dec 7 01:02:03 2026 sshd-session\n99102 99101 bash Mon Dec 7 01:02:03 2026 -bash\n'
    printf '99103 99102 bash Mon Dec 7 01:02:03 2026 /bin/bash runaway.sh\n99104 99103 sleep Mon Dec 7 01:02:03 2026 sleep 9\n'
    printf '99105 1 php-fpm Mon Dec 7 01:02:03 2026 php-fpm\n99106 1 frpc Mon Dec 7 01:02:03 2026 frpc\n'
    printf '99107 1 unbound Mon Dec 7 01:02:03 2026 ./unbound run -c ./unbound.conf\n'
    printf '99108 1 bash Mon Dec 7 01:02:03 2026 /bin/bash %s/unbound_start.sh --share-watch abc\n' "$WORKDIR"
    printf '99109 %s sleep Mon Dec 7 01:02:03 2026 sleep 5\n' "$rescue_pid"
}
printf '{"pid":99107,"start":"Mon Dec  7 01:02:03 2026"}\n' > "$SECURE_STATE/core-lease"
kill() { printf '%s\n' "$*" >> "$TEST_ROOT/signals"; }
queue() {
    local stamp;printf -v stamp '%(%s)T' -1
    printf '%s\n%s\n%s\n' "$1" "$2" "$stamp" > "$FILE_PATH/.salksd-data/rescue.request"
}
queue service aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
secure_rescue_poll
[[ -f "$FILE_PATH/.salksd-data/rescue-paused" ]]
for pid in 99107 99108 99109; do grep -qx -- "-KILL -- $pid" "$TEST_ROOT/signals"; done
for pid in "$rescue_pid" 99101 99102 99103 99104 99105 99106; do
    if grep -q -- "-- $pid$" "$TEST_ROOT/signals"; then echo 'ERROR: service rescue crossed scope'; exit 1; fi
done
before=$(wc -l < "$TEST_ROOT/signals")
secure_rescue_poll
[[ $(wc -l < "$TEST_ROOT/signals") == "$before" ]]
: > "$TEST_ROOT/signals"
printf '{"pid":99107,"start":"Mon Dec  7 09:09:09 2026"}\n' > "$SECURE_STATE/core-lease"
queue service dddddddddddddddddddddddddddddddd
secure_rescue_poll
if grep -q -- '-- 99107$' "$TEST_ROOT/signals"; then echo 'ERROR: reused core PID targeted'; exit 1; fi
printf '{"pid":99107,"start":"Mon Dec  7 01:02:03 2026"}\n' > "$SECURE_STATE/core-lease"
: > "$TEST_ROOT/signals"
queue account bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
secure_rescue_poll
for pid in 99103 99104 99106 99107 99108 99109; do grep -qx -- "-STOP -- $pid" "$TEST_ROOT/signals"; grep -qx -- "-KILL -- $pid" "$TEST_ROOT/signals"; done
for pid in "$rescue_pid" 99101 99102 99105; do if grep -q -- "-- $pid$" "$TEST_ROOT/signals"; then exit 1; fi; done
# Every selected process is stopped before the first KILL in a pass.
[[ $(head -n 6 "$TEST_ROOT/signals" | grep -c -- '^-STOP') == 6 ]]
: > "$TEST_ROOT/signals"
MOCK_SNAPSHOT_FAIL=1
queue account cccccccccccccccccccccccccccccccc
secure_rescue_poll
[[ ! -s "$TEST_ROOT/signals" ]]
grep -q '"status":"failed"' "$FILE_PATH/.salksd-data/rescue-result.json"
echo 'PASS: scoped rescue, account-wide parent/child freeze, protected SSH/PHP/worker, pause, no replay, no stale-PID kill'
