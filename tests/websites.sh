#!/bin/bash
# Real migration and rendering; platform, network and process signals are mocked.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT/lib/unbound-secure.sh"
TEST_ROOT=${SALKSD_WEB_TEST_ROOT:-$(mktemp -d)}
USERNAME=fixture; CURRENT_DOMAIN=example.test; HOSTNAME=s16.example.test
secure_web_sites_root() { printf '%s/sites' "$TEST_ROOT"; }
secure_web_state_root() { printf '%s/state' "$TEST_ROOT"; }
secure_web_locator() { printf '%s/active-site' "$(secure_web_state_root)"; }
secure_web_shortcut() { printf '%s/bin/unbound-start' "$TEST_ROOT"; }
mkdir -p "$(secure_web_sites_root)" "$(secure_web_state_root)" "$TEST_ROOT/bin"
secure_web_use api.fixture.example.test
mkdir -p "$WORKDIR" "$FILE_PATH"; secure_init
CONFIG_FILE=./unbound.conf; UNBOUND_EXEC=./unbound; LOG_FILE=./keepalive.log
UUID=11111111-1111-4111-8111-111111111111
private_key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
public_key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
available_ip=127.0.0.1; VLESS_PORT=41001; TUIC_PORT=41002; HY2_PORT=41003
TLS_SERVER_NAME=api.fixture.example.test; PROXYIP=false
web_records="$TEST_ROOT/records"; web_calls="$TEST_ROOT/calls"; web_certs="$TEST_ROOT/certificates"
printf '%s php %s\n' "$SITE_DOMAIN" "${WORKDIR%/logs}" > "$web_records"
: > "$web_calls"; : > "$web_certs"
devil() {
    case "$1 $2 ${3:-}" in
        'www list ') cat "$web_records" ;;
        'vhost list ') printf '203.0.113.8 web.example.test\n' ;;
        'ssl www list') cat "$web_certs" ;;
        'ssl www add') [[ "${FAIL_CERT:-0}" == 0 ]] || return 1
            printf '%s 2026.01.01 00:00 2027.01.01 00:00 %s Enabled %s\n' "$7" "$4" "$7" >> "$web_certs" ;;
        'ssl www del') awk -v d="$5" '$NF!=d' "$web_certs" > "$web_certs.new"; mv "$web_certs.new" "$web_certs" ;;
        'www options '*) return 0 ;;
        'www add '*) [[ "$4" == php ]]; mkdir -p "$5/public_html" "$5/logs"; chmod 755 "$5" "$5/public_html"
            printf '%s php %s\n' "$3" "$5" >> "$web_records"; printf 'add %s\n' "$3" >> "$web_calls" ;;
        'www del '*) [[ "${FAIL_RETIRE:-0}" == 0 ]] || return 1
            awk -v d="$3" '$1!=d' "$web_records" > "$web_records.new"; mv "$web_records.new" "$web_records"; printf 'del %s\n' "$3" >> "$web_calls" ;;
        'port list ') printf 'Port Type Description\n' ;;
        *) echo 'Unexpected platform command' >&2; return 1 ;;
    esac
}
secure_web_dns() { [[ "$2" == 203.0.113.8 && "${FAIL_DNS:-0}" == 0 ]]; }
secure_web_probe() { [[ "${FAIL_TLS:-0}" == 0 && "$(cat "$2")" == "$3" ]] && grep -q " $1$" "$web_certs"; }
secure_process_guard() { :; }
secure_stop_managed() { printf stopped > "$TEST_ROOT/core"; }
secure_start_core() {
    [[ "${FAIL_CORE:-}" != "$SITE_DOMAIN" ]] || return 1
    printf '%s' "$SITE_DOMAIN" > "$TEST_ROOT/core"
}
secure_start_worker() { :; }
load_config() { secure_load_keepalive "$WORKDIR/keepalive.conf" && secure_init; }
download_unbound_binary() { printf '#!/bin/bash\nexit 0\n' > "$UNBOUND_EXEC"; chmod 700 "$UNBOUND_EXEC"; }
sleep() { :; }
(
    FAIL_DNS=1
    if secure_install_domain_selection <<< new.example.test; then exit 1; fi
    [[ "$SITE_DOMAIN" == api.fixture.example.test && ! -s "$web_calls" ]]
    FAIL_DNS=0
    secure_install_domain_selection <<< New.Example.Test
    [[ "$SITE_DOMAIN" == new.example.test && ! -s "$web_calls" ]]
)
echo 'PASS: first-install domain selection validates DNS without provisioning'
secure_prepare_certificate
cd "$WORKDIR"
secure_jq -n --arg uuid "$UUID" '{inbounds:[
 {type:"tuic",listen:"127.0.0.1",listen_port:41002,users:[{uuid:$uuid,password:"fixture"}],tls:{certificate_path:"cert.pem",key_path:"private.key"}},
 {type:"hysteria2",listen:"127.0.0.1",listen_port:41003,users:[{password:"fixture"}],tls:{certificate_path:"cert.pem",key_path:"private.key"}},
 {type:"vless",listen:"127.0.0.1",listen_port:41001,users:[{uuid:$uuid,flow:"xtls-rprx-vision"}],tls:{server_name:"example.test",reality:{short_id:[""]}}}]}' > "$CONFIG_FILE"
secure_capture_config "$CONFIG_FILE"; secure_write_keepalive; secure_publish
printf '#!/bin/bash\nexit 0\n' > "$WORKDIR/unbound_start.sh"; chmod 700 "$WORKDIR/unbound_start.sh"
printf 'bash "%s/unbound_start.sh"\n' "$WORKDIR" > "$(secure_web_shortcut)"
printf '%s\n' "$SITE_DOMAIN" > "$WORKDIR/keepalive.log"
printf '%s\n' "$SITE_DOMAIN" > "$SECURE_STATE/share-sync.log"
secure_web_remember_site; secure_cleanup_runtime
old_state=$SECURE_STATE; old_site=${WORKDIR%/logs}; old_key=$(secure_read "$SECURE_STATE/private.key" | openssl dgst -sha256)
old_token=$(secure_read "$SECURE_STATE/token"); old_cert=$(openssl x509 -in "$SECURE_STATE/cert.pem" -noout -fingerprint -sha256)
owner=$(secure_jq -Sc '.inbounds|map(.users)' "$SECURE_STATE/server.json")
for domain in new.example.test xn--a.example.test a.co; do secure_web_valid "$domain"; done
for domain in localhost a..test -a.example.test a-.example.test a.example.test. https://a.test a.test/path a.test:443 'a.test;id' 127.0.0.1; do
    if secure_web_valid "$domain"; then exit 1; fi
done
echo 'PASS: strict website hostname validation'
if [[ "$(uname -s)" != MINGW* ]] && ln -s "$TEST_ROOT/sites" "$TEST_ROOT/home-link" 2>/dev/null && [[ -L "$TEST_ROOT/home-link" ]]; then
    (
        HOME="$TEST_ROOT/home-link"
        secure_web_real_dir "$HOME/$SITE_DOMAIN" >/dev/null
        ln -s "$TEST_ROOT/sites/$SITE_DOMAIN" "$TEST_ROOT/sites/other-site-link"
        if secure_web_real_dir "$HOME/other-site-link/logs" >/dev/null; then exit 1; fi
        echo 'PASS: HOME alias accepted; nested alias rejected'
    )
fi
mkdir -p "$TEST_ROOT/sites/occupied.example.test"
printf '%s' unrelated > "$TEST_ROOT/sites/occupied.example.test/sentinel"
if secure_web_cli occupied.example.test; then exit 1; fi
[[ "$(cat "$TEST_ROOT/sites/occupied.example.test/sentinel")" == unrelated && ! -s "$web_calls" ]]
if secure_web_archive_tree occupied.example.test site '0:0' "$old_state/backups/move-20261225-120000-1-aabbcc-retired-site"; then exit 1; fi
[[ -f "$TEST_ROOT/sites/occupied.example.test/sentinel" ]]
(umask 077; mkdir "$old_state/storage-before")
printf 'history' | secure_store_stream "$old_state/storage-before/map"
mkdir -m 700 "$old_state/backups/20261101-120000-1-aabbcc"
printf '%s' "historical-$SITE_DOMAIN" > "$old_state/backups/20261101-120000-1-aabbcc/metadata"
echo 'PASS: existing target and mismatched directory identity left intact'
printf '%s' untouched > "$old_state/backups/operator-notes"
if secure_web_cli new.example.test; then exit 1; fi
[[ "$(cat "$old_state/backups/operator-notes")" == untouched && ! -s "$web_calls" ]]
mv "$old_state/backups/operator-notes" "$TEST_ROOT/operator-notes"
echo 'PASS: unrecognized backup entries stop migration before platform changes'
FAIL_DNS=1
if secure_web_cli new.example.test; then exit 1; fi
[[ ! -s "$web_calls" && -d "$old_site" ]]
FAIL_DNS=0; FAIL_CERT=1
if secure_web_cli new.example.test; then exit 1; fi
[[ -d "$old_site" && ! -d "$(secure_web_sites_root)/new.example.test" ]]
FAIL_CERT=0; FAIL_CORE=new.example.test
if secure_web_cli new.example.test; then exit 1; fi
[[ "$(cat "$TEST_ROOT/core")" == api.fixture.example.test && -d "$old_state" ]]
[[ "$(cat "$(secure_web_locator)")" == api.fixture.example.test ]]
echo 'PASS: DNS, ACME and core startup failures keep original service and encoded candidate diagnostics'
FAIL_CORE=''
# The supervisor must not hold an open handle to the directory being renamed on Windows.
cd "$TEST_ROOT"
FAIL_RETIRE=1
if secure_web_cli new.example.test; then exit 1; fi
secure_web_installer_paths; load_config
[[ "$SITE_DOMAIN" == new.example.test && -f "$SECURE_STATE/website-retire.json" ]]
FAIL_RETIRE=0
secure_web_cli new.example.test
secure_web_installer_paths; load_config; cd "$WORKDIR"
[[ "$SITE_DOMAIN" == new.example.test && "$TLS_SERVER_NAME" == node.internal ]]
[[ ! -e "$old_site" && ! -e "$old_state" ]]
[[ "$(secure_read "$SECURE_STATE/backups/20261101-120000-1-aabbcc/metadata")" == historical-api.fixture.example.test ]]
[[ "$(secure_read "$SECURE_STATE/storage-before/map")" == history ]]
secure_backup_usable "$(cat "$SECURE_STATE/last-backup")"
[[ "$(secure_read "$SECURE_STATE/token")" == "$old_token" && "$(secure_read "$SECURE_STATE/private.key" | openssl dgst -sha256)" == "$old_key" ]]
[[ "$(secure_jq -Sc '.inbounds|map(.users)' "$SECURE_STATE/server.json")" == "$owner" ]]
cert=$(openssl x509 -in "$SECURE_STATE/cert.pem" -noout -fingerprint -sha256)
[[ "$cert" != "$old_cert" ]]
openssl verify -CAfile "$SECURE_STATE/cert.pem" -verify_hostname node.internal "$SECURE_STATE/cert.pem" >/dev/null
if openssl verify -CAfile "$SECURE_STATE/cert.pem" -verify_hostname api.fixture.example.test "$SECURE_STATE/cert.pem" >/dev/null 2>&1; then exit 1; fi
grep -Fq "$WORKDIR/unbound_start.sh" "$(secure_web_shortcut)"
secure_jq -e '.website=="new.example.test" and (.wake.command[1]|contains("new.example.test"))' "$FILE_PATH/.salksd-data/bundle.json" >/dev/null
if grep -rlaF api.fixture.example.test "$SECURE_STATE" "${WORKDIR%/logs}" "$TEST_ROOT/bin"; then exit 1; fi
echo 'PASS: full path migration, old binding retirement, one-time certificate replacement, private key and accounts preserved'
cd "$TEST_ROOT"
secure_web_cli next.example.test
secure_web_installer_paths; load_config; cd "$WORKDIR"
[[ "$(openssl x509 -in "$SECURE_STATE/cert.pem" -noout -fingerprint -sha256)" == "$cert" ]]
[[ ! -d "$(secure_web_sites_root)/new.example.test" && ! -d "$(secure_web_state_root)/new.example.test" ]]
cd "$TEST_ROOT"
secure_operation --default-domain
secure_web_installer_paths; load_config; cd "$WORKDIR"
[[ "$SITE_DOMAIN" == api.fixture.example.test && "$(openssl x509 -in "$SECURE_STATE/cert.pem" -noout -fingerprint -sha256)" == "$cert" ]]
[[ -z "$(secure_web_record next.example.test)" && ! -d "$SECURE_STATE/operation.lock" ]]
[[ "$(secure_read "$SECURE_STATE/storage-before/map")" == history ]]
echo 'PASS: subsequent move and explicit restore-default reuse the certificate; normal recovery follows active location'
