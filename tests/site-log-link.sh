#!/bin/bash
# Exercise Serv00's PHP site layout without opening the access log or using devil.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT/lib/unbound-secure.sh"
fixture=$(mktemp -d)
secure_web_sites_root() { printf '%s/sites' "$fixture"; }
SECURE_STATE="$fixture/private"
SITE_DOMAIN=new.example.test
old=old.example.test
site="$fixture/sites/$old"
dest="$SECURE_STATE/backups/move-20261228-100000-12-aa22dd-retired-site"
mkdir -p "$site/logs" "$site/public_html" "$SECURE_STATE/backups"
reference="/usr/local/devil/logs/httpd/users/$(id -un)/$old"
ln -s "$reference" "$site/logs/access"
id_before=$(secure_web_tree_id "$site")
if secure_web_log_link "$site/logs/access" "$SITE_DOMAIN"; then exit 1; fi
ln -s "$reference" "$site/logs/unrelated"
if secure_web_tree_id "$site" >/dev/null; then exit 1; fi
mv "$site/logs/unrelated" "$fixture/unrelated"
secure_web_archive_tree "$old" site "$id_before" "$dest"
[[ ! -L "$dest/logs/access" && "$(secure_read "$dest/logs/access")" == "$reference" ]]
secure_web_archive_tree "$old" site "$id_before" "$dest"
echo 'PASS: exact platform link, unrelated link rejection, archive and retry'
