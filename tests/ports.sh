#!/bin/bash
# Strict three-slot platform simulation. Never connects to a hosting account.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT/lib/unbound-secure.sh"
TEST_ROOT=${SALKSD_PORT_TEST_ROOT:-$(mktemp -d)}
WORKDIR="$TEST_ROOT/site/logs"; FILE_PATH="$TEST_ROOT/site/public_html"
SALKSD_STATE_DIR="$TEST_ROOT/state"
mkdir -p "$WORKDIR" "$FILE_PATH/.salksd-data"
secure_init
records="$TEST_ROOT/records"; calls="$TEST_ROOT/calls"
: > "$records"; : > "$calls"

devil() {
    [[ "$1" != binexec ]] || return 0
    [[ "$1" == port ]] || return 1
    local proto=${3:-} port=${4:-} description=${5:-} count=0 p n d
    case "$2" in
        list)
            [[ "${FAIL_LIST:-0}" == 0 ]] || return 1
            printf 'Port Type Description\n'
            while read -r p n d; do [[ -z "$p" ]] || printf '%s %s %s\n' "$n" "$p" "$d"; done < "$records" ;;
        del)
            printf 'del %s %s\n' "$proto" "$port" >> "$calls"
            [[ "${FAIL_DEL:-}" != "$proto $port" ]] || return 1
            awk -v p="$proto" -v n="$port" '!($1==p && $2==n)' "$records" > "$records.new"
            mv "$records.new" "$records" ;;
        add)
            printf 'add %s %s\n' "$proto" "$port" >> "$calls"
            [[ "${FAIL_ADD:-}" != "$proto $port" ]] || return 1
            while read -r p n d; do
                [[ -n "$p" ]] || continue
                [[ "$proto $port" != "$p $n" ]] || return 1
                ((count+=1))
            done < "$records"
            (( count < 3 )) || { echo 'mock: three registration slots exhausted' >&2; return 1; }
            printf '%s %s %s\n' "$proto" "$port" "$description" >> "$records" ;;
        *) return 1 ;;
    esac
}

reset_records() {
    printf '%s\n' "$1" > "$records"
    : > "$calls"
    cp "$records" "$TEST_ROOT/before"
}

expect_restored() {
    diff -u <(sed 's/ *$//' "$TEST_ROOT/before" | sort) <(sed 's/ *$//' "$records" | sort)
    [[ ! -e "$SECURE_STATE/port-transaction" && ! -e "$SECURE_STATE/operation.lock" ]]
}

check_required() {
    local current line
    current=$(secure_port_snapshot)
    while IFS= read -r line; do [[ -z "$line" ]] || secure_ports_has "$current" "$line"; done <<< "$REQUIRED"
    : > "$TEST_ROOT/launched"
}

REQUIRED=$'tcp 41001\nudp 41002\nudp 41003'
reset_records "$REQUIRED"
secure_ports_with "$REQUIRED" restore check_required
[[ ! -s "$calls" ]]
expect_restored
echo 'PASS: all required registrations present means no add/del calls'

reset_records $'tcp 41001 owner\nudp 41002 retained\ntcp 45000 another app'
secure_ports_with "$REQUIRED" restore check_required
expect_restored
[[ "$(cat "$calls")" == $'del tcp 45000\nadd udp 41003\ndel udp 41003\nadd tcp 45000' ]]
echo 'PASS: only the one missing slot is borrowed; description and unrelated records restored'

reset_records ''
secure_ports_with "$REQUIRED" restore check_required
expect_restored
echo 'PASS: initially empty reservations return to empty after startup'

REQUIRED=$'tcp 42000\nudp 42000\nudp 42001'
reset_records $'tcp 43000 one\ntcp 43001 two\nudp 43002 three'
secure_ports_with "$REQUIRED" restore check_required
expect_restored
[[ $(grep -c '^add' "$calls") == 6 ]]
echo 'PASS: TCP and UDP with the same number occupy two of the fixed three slots'

REQUIRED=$'tcp 41001\nudp 41002\nudp 41003'
reset_records $'tcp 45000 old-a\nudp 45001 old-b\nudp 45002 old-c'
FAIL_ADD='udp 41002'
if secure_ports_with "$REQUIRED" restore check_required; then echo 'ERROR: failed registration accepted'; exit 1; fi
unset FAIL_ADD
expect_restored
echo 'PASS: partial registration failure restores original records'

reset_records $'tcp 45000 old-a\nudp 45001 old-b\nudp 45002 old-c'
if secure_ports_with "$REQUIRED" restore false; then echo 'ERROR: failed core reported success'; exit 1; fi
expect_restored
echo 'PASS: failed launch also restores original records'

reset_records $'tcp 41001 owner\nudp 41002 retained\ntcp 45000 old-app'
FAIL_ADD='tcp 45000'
if secure_ports_with "$REQUIRED" restore check_required; then echo 'ERROR: failed restoration reported success'; exit 1; fi
[[ -d "$SECURE_STATE/port-transaction" ]]
secure_jq -e '.reason=="port-restore"' "$FILE_PATH/.salksd-data/launch-error.json" >/dev/null
unset FAIL_ADD
secure_ports_with "$REQUIRED" restore check_required
expect_restored
echo 'PASS: restoration failure retains a retryable journal and a sanitized notice'

reset_records "$REQUIRED"
FAIL_LIST=1
if secure_ports_with "$REQUIRED" restore check_required; then echo 'ERROR: unavailable port list accepted'; exit 1; fi
unset FAIL_LIST
[[ ! -s "$calls" ]]
expect_restored
echo 'PASS: an unreadable registration table causes no mutations'

reset_records "$REQUIRED"
if secure_ports_with $'tcp 1\nudp 1\ntcp 2\nudp 2' restore :; then echo 'ERROR: four required registrations accepted'; exit 1; fi
if secure_ports_with $'tcp 41001\ntcp 41001' restore :; then echo 'ERROR: duplicate required registration accepted'; exit 1; fi
[[ ! -s "$calls" ]]
expect_restored
echo 'PASS: invalid requirements rejected before any platform change'

reset_records "$REQUIRED"
mkdir "$SECURE_STATE/operation.lock"
if secure_ports_with "$REQUIRED" restore check_required; then echo 'ERROR: concurrent port mutation accepted'; exit 1; fi
rmdir "$SECURE_STATE/operation.lock"
[[ ! -s "$calls" ]]
expect_restored
echo 'PASS: existing operation lock prevents a parallel port transaction'

reset_records $'tcp 45000 old-a\nudp 45001 old-b\nudp 45002 old-c'
secure_ports_with "$REQUIRED" keep check_required
[[ "$(secure_port_snapshot)" == "$REQUIRED" && ! -d "$SECURE_STATE/port-transaction" ]]
echo 'PASS: explicit first-install keep mode retains the new service registrations'

reading() { printf -v "$2" '%s' "${INSTALL_CHOICE:-y}"; }
purple() { :; }
shuf() {
    local next
    next=$(cat "$TEST_ROOT/next" 2>/dev/null || echo 47000)
    next=$((next+1)); printf '%s\n' "$next" > "$TEST_ROOT/next"; printf '%s\n' "$next"
}
reset_records $'tcp 45000 old-a\nudp 45001 old-b\nudp 45002 old-c'
unset VLESS_PORT TUIC_PORT HY2_PORT
SALKSD_OPERATION_HELD=1 secure_install_ports
[[ "$SALKSD_INSTALL_PORT_MODE" == restore && "$VLESS_PORT" == 47001 && "$TUIC_PORT" == 47002 && "$HY2_PORT" == 47003 ]]
secure_ports_restore
expect_restored
echo 'PASS: first installation defaults to preserving existing registrations and assigns its own listeners'

# A single-port change must also work when all three slots belong to other apps.
reset_records $'tcp 45000 old-a\nudp 45001 old-b\nudp 45002 old-c'
VLESS_PORT=41001; TUIC_PORT=41002; HY2_PORT=41003
CONFIG_FILE="$WORKDIR/unbound.conf"; SECURE_BACKUP="$TEST_ROOT/backup"
mkdir -p "$SECURE_BACKUP"
secure_jq -n '{inbounds:[{type:"vless",listen_port:41001},{type:"tuic",listen_port:41002},{type:"hysteria2",listen_port:41003}]}' > "$CONFIG_FILE"
secure_replace_ports tuic
[[ "$VLESS_PORT" == 41001 && "$TUIC_PORT" != 41002 && "$HY2_PORT" == 41003 ]]
secure_jq -e '.inbounds[0].listen_port==41001 and .inbounds[2].listen_port==41003 and .inbounds[1].listen_port!=41002' "$CONFIG_FILE" >/dev/null
expect_restored
echo 'PASS: changing one unregistered listener preserves unrelated registrations and both other listeners'

# Verify the real FreeBSD sockstat parser, including both protocols on one port.
sockstat() {
    printf '%s\n' 'USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS' \
      'fixture unbound 99101 8 tcp4 127.0.0.1:42000 *:*' \
      'fixture unbound 99101 9 udp6 [::]:42000 *:*' \
      'fixture unbound 99101 10 udp4 *:42001 *:*' \
      'fixture other 99102 5 tcp4 *:45000 *:*'
}
kill() { [[ "$1" == -0 && "$2" == 99101 ]]; }
sleep() { :; }
secure_ports_wait 99101 $'tcp 42000\nudp 42000\nudp 42001'
if secure_ports_wait 99101 $'tcp 42000\nudp 42000\nudp 42002'; then echo 'ERROR: missing socket reported ready'; exit 1; fi
if secure_ports_wait 99102 $'tcp 45000'; then echo 'ERROR: dead process reported ready'; exit 1; fi
echo 'PASS: readiness requires the matching PID and every TCP/UDP listening socket'
