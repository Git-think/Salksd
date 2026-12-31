#!/bin/bash
# Website migration is independent of the proxy's persisted TLS identity.
secure_web_valid() {
    local value=${1:-} label
    [[ ${#value} -le 253 && "$value" == *.* && "$value" != *..* && "$value" != *. ]] || return 1
    [[ "$value" =~ ^[a-z0-9.-]+$ && "${value##*.}" =~ ^[a-z][a-z0-9-]*$ ]] || return 1
    local -a labels
    IFS=. read -r -a labels <<< "$value"
    for label in "${labels[@]}"; do
        [[ ${#label} -ge 1 && ${#label} -le 63 && "$label" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]] || return 1
    done
}

secure_web_load() {
    local parent
    parent=$(basename "$(dirname "$WORKDIR")")
    if secure_web_valid "$parent"; then SITE_DOMAIN=$parent; else SITE_DOMAIN="api.${USERNAME:-fixture}.${CURRENT_DOMAIN:-example.test}"; fi
    WEBSITE_DOMAIN=$SITE_DOMAIN
    [[ ! -L "$SECURE_STATE/website.json" ]] || return 1
    if [[ -f "$SECURE_STATE/website.json" ]]; then
        secure_jq -e --arg site "$SITE_DOMAIN" '.site==$site and .domain==$site' "$SECURE_STATE/website.json" >/dev/null || return 1
        WEBSITE_DOMAIN=$(secure_jq -r '.domain' "$SECURE_STATE/website.json") || return 1
    fi
    secure_web_valid "$WEBSITE_DOMAIN"
}

secure_web_locator() { printf '%s/.config/salksd/active-site' "$HOME"; }
secure_web_default() { printf 'api.%s.%s' "$USERNAME" "$CURRENT_DOMAIN"; }
secure_web_sites_root() { printf '%s/domains' "$HOME"; }
secure_web_state_root() { printf '%s/.config/salksd' "$HOME"; }
secure_web_shortcut() { printf '%s/bin/unbound-start' "$HOME"; }

secure_web_use() {
    secure_web_valid "$1" || return 1
    SITE_DOMAIN=$1; WEBSITE_DOMAIN=$1
    WORKDIR="$(secure_web_sites_root)/$SITE_DOMAIN/logs"
    WORKDIR_PATH=$WORKDIR; FILE_PATH="${WORKDIR%/logs}/public_html"
    SECURE_STATE="$(secure_web_state_root)/$SITE_DOMAIN"
}

secure_web_installer_paths() {
    SITE_DOMAIN=$(secure_web_default) || return 1
    local locator
    locator=$(secure_web_locator) || return 1
    [[ ! -L "$locator" ]] || return 1
    if [[ -f "$locator" ]]; then
        IFS= read -r SITE_DOMAIN < "$locator" || return 1
        secure_web_valid "$SITE_DOMAIN" || return 1
    fi
    secure_web_use "$SITE_DOMAIN" || return 1
    SECURE_STATE=${SALKSD_STATE_DIR:-$SECURE_STATE}
    secure_web_load
}

secure_web_remember_site() {
    local locator directory temp
    locator=$(secure_web_locator) || return 1
    directory=${locator%/*}
    secure_web_valid "$SITE_DOMAIN" || return 1
    [[ ! -L "$locator" && ! -d "$locator" ]] || return 1
    (umask 077; mkdir -p "$directory") || return 1
    temp=$(mktemp "$directory/.active-site.XXXXXX") || return 1
    printf '%s\n' "$SITE_DOMAIN" > "$temp" && mv "$temp" "$locator"
}

secure_install_domain_selection() {
    # An installed service uses the separate migration transaction.
    [[ ! -s "$WORKDIR/keepalive.conf" && ! -s "$SECURE_STATE/server.json" ]] || return 0
    local domain
    read -r -p "网站域名（回车使用 $SITE_DOMAIN；自有域名请先设置网站 IP）：" domain || return 1
    domain=${domain:-$SITE_DOMAIN}; domain=${domain,,}
    secure_web_valid "$domain" || { echo '请输入纯域名，不含协议、路径或端口。' >&2; return 1; }
    if [[ "$domain" != "$SITE_DOMAIN" ]]; then
        local target record ip
        target="$(secure_web_sites_root)/$domain"
        record=$(secure_web_record "$domain") || return 1
        [[ ! -e "$target" && ! -L "$target" && ! -e "$(secure_web_state_root)/$domain" &&
           ! -L "$(secure_web_state_root)/$domain" && -z "$record" ]] || {
            echo '目标站点或私有目录已存在，未覆盖。' >&2; return 1;
        }
        ip=$(devil vhost list | awk '/^[0-9]+\./ {if (!ip) ip=$1} END {print ip}') || return 1
        [[ "$ip" =~ ^[0-9.]+$ ]] && secure_web_dns "$domain" "$ip" || {
            echo '请先将自选域名的 A 记录指向网站 IP，并确认没有 AAAA 记录。' >&2; return 1;
        }
    fi
    secure_web_use "$domain" || return 1
    SECURE_STATE=${SALKSD_STATE_DIR:-$SECURE_STATE}
    secure_web_load
}

secure_web_hosts() {
    printf '%s\n' "$WEBSITE_DOMAIN"
}

secure_web_record() {
    local records
    records=$(devil www list) || return 1
    printf '%s\n' "$records" | awk -v domain="$1" '$1==domain {print $2 " " $3}'
}

secure_web_dns() {
    # ACME requires the website IP, not the cache/SSH addresses on this account.
    php -r '$host=$argv[1];$ip=$argv[2];$a=gethostbynamel($host);
        if (!$a || count(array_diff($a,[$ip])) || dns_get_record($host,DNS_AAAA)!==[]) {exit(1);}' -- "$1" "$2"
}

secure_web_probe() {
    local domain=$1 file=$2 expected=$3 body
    body=$(curl --noproxy '*' --proto '=https' --connect-timeout 6 --max-time 15 -fsS \
        "https://$domain/.well-known/acme-challenge/${file##*/}" 2>/dev/null) || return 1
    [[ "$body" == "$expected" ]]
}

secure_web_cli() (
    local domain=${1,,} request
    secure_web_valid "$domain" || { echo '请输入纯域名，不含协议、路径或端口。' >&2; return 1; }
    secure_init || return 1
    request=$(mktemp "$(secure_web_state_root)/.website-request.XXXXXX") || return 1
    trap 'rm -f -- "$request"' EXIT
    secure_jq -nc --arg domain "$domain" '{domain:$domain}' > "$request" || return 1
    secure_operation --change-domain all "$request"
)
