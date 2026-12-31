#!/bin/bash
# A website move is staged independently, then committed to the new home.
secure_web_repath() {
    local file=$1 before=$2 after=$3 next
    [[ -f "$file" && ! -L "$file" ]] || return 1
    next=$(mktemp "${file%/*}/.repath.XXXXXX") || return 1
    if ! secure_read "$file" | MSYS2_ARG_CONV_EXCL='*' php -r 'echo str_replace($argv[1],$argv[2],stream_get_contents(STDIN));' -- "$before" "$after" > "$next"; then
        rm -f "$next"; return 1
    fi
    if secure_encoded "$file"; then secure_store "$next" "$file" && rm -f "$next"
    else
        local mode
        case "$(uname -s)" in FreeBSD) mode=$(stat -f %Lp "$file") ;; *) mode=$(stat -c %a "$file") ;; esac
        chmod "$mode" "$next" && mv "$next" "$file"
    fi
}

secure_web_issue() {
    local domain=$1 ip=$2 directory=$3 probe nonce attempt certificates
    mkdir -p "$directory/.well-known/acme-challenge" || return 1
    chmod 755 "$directory/.well-known" "$directory/.well-known/acme-challenge" || return 1
    probe=$(mktemp "$directory/.well-known/acme-challenge/domain-check.XXXXXX") || return 1
    nonce=$(openssl rand -hex 32) || return 1
    printf '%s' "$nonce" > "$probe" && chmod 644 "$probe" || return 1
    if ! secure_web_probe "$domain" "$probe" "$nonce"; then
        certificates=$(devil ssl www list) || return 1
        # Never remove a pre-existing certificate to retry a failed network check.
        [[ -z "$(printf '%s\n' "$certificates" | awk -v d="$domain" '$NF==d {print}')" ]] || return 1
        devil ssl www add "$ip" le le "$domain" >> "$SECURE_BACKUP/website.log" 2>&1 || return 1
        for ((attempt=0; attempt<5; attempt++)); do
            if secure_web_probe "$domain" "$probe" "$nonce"; then break; fi
            sleep 2
        done
        (( attempt < 5 )) || return 1
    fi
    rm -f "$probe"
}

secure_web_proxy_certificate() {
    local old=$1 name=node.internal description
    secure_cert_valid "$SECURE_STATE/cert.pem" "$SECURE_STATE/private.key" "$TLS_SERVER_NAME" || return 1
    description=$(openssl x509 -in "$SECURE_STATE/cert.pem" -noout -subject -ext subjectAltName) || return 1
    if [[ "$TLS_SERVER_NAME" != "$old" && "$description" != *"$old"* ]]; then return 0; fi
    # The operator explicitly requires the former website name to disappear from
    # the live certificate too. Reuse the private key; issue only this one time.
    secure_read "$SECURE_STATE/private.key" > "$WORKDIR/private.key" || return 1
    chmod 600 "$WORKDIR/private.key"
    openssl req -new -x509 -sha256 -days 3650 -key "$WORKDIR/private.key" \
        -subj "/CN=$name" -addext "subjectAltName=DNS:$name" \
        -addext 'basicConstraints=critical,CA:FALSE' -addext 'keyUsage=critical,digitalSignature' \
        -addext 'extendedKeyUsage=serverAuth' -out "$WORKDIR/cert.pem" || return 1
    secure_cert_valid "$WORKDIR/cert.pem" "$WORKDIR/private.key" "$name" || return 1
    cp "$WORKDIR/cert.pem" "$SECURE_STATE/cert.pem" || return 1
    TLS_SERVER_NAME=$name
}

# Retire by a same-filesystem rename into private storage. Never recursively
# delete a source tree. A retry must still refer to the very same directory.
secure_web_real_dir() {
    local path=$1 home real
    [[ "$path" == /* && "$path" != / && -d "$path" && ! -L "$path" ]] || return 1
    real=$(cd "$path" && pwd -P) || return 1
    if [[ "$real" != "$path" ]]; then
        # Serv00: HOME is /home/account, while the platform returns /usr/home/account.
        # Only normalize HOME itself, never symlinks inside the account.
        home=$(cd "$HOME" && pwd -P) || return 1
        [[ "$path" == "$HOME/"* && "$real" == "$home/${path#"$HOME/"}" ]] || return 1
    fi
    printf '%s' "$real"
}

# Serv00 adds exactly one link to its own access log. Never dereference it.
secure_web_log_link() {
    local link=$1 domain=$2 expected
    [[ -L "$link" && ! -L "${link%/*}" ]] && secure_web_valid "$domain" || return 1
    expected="/usr/local/devil/logs/httpd/users/$(id -un)/$domain"
    [[ "$(readlink "$link")" == "$expected" ]]
}

secure_web_tree_id() {
    local path=$1 unsafe
    [[ "$path" == /* && "$path" != / && -d "$path" && ! -L "$path" && -O "$path" ]] || return 1
    secure_web_real_dir "$path" >/dev/null || return 1
    if [[ "${path%/*}" == "$(secure_web_sites_root)" && -L "$path/logs/access" ]]; then
        secure_web_log_link "$path/logs/access" "${path##*/}" || return 1
        unsafe=$(find "$path" ! -type d ! -type f ! -path "$path/logs/access" -print -quit) || return 1
    else
        unsafe=$(find "$path" ! -type d ! -type f -print -quit) || return 1
    fi
    [[ -z "$unsafe" ]] || return 1
    case "$(uname -s)" in
        FreeBSD) stat -f '%d:%i' "$path" ;;
        *) stat -c '%d:%i' "$path" ;;
    esac
}

secure_web_matches() {
    local record root physical
    record=$(secure_web_record "$1") || return 1
    root=$(secure_web_sites_root) || return 1
    physical=$(secure_web_real_dir "$root") || return 1
    [[ "$record" == "php $root/$1" || "$record" == "php $root/$1/public_html" ||
       "$record" == "php $physical/$1" || "$record" == "php $physical/$1/public_html" ]]
}

secure_web_archive_tree() {
    local domain=$1 role=$2 expected=$3 dest=$4 source identity parent
    secure_web_valid "$domain" && [[ "$expected" =~ ^[0-9]+:[0-9]+$ ]] || return 1
    case "$role" in
        site) source="$(secure_web_sites_root)/$domain" ;;
        state) source="$(secure_web_state_root)/$domain" ;;
        bootstrap) source="$SECURE_STATE/website-bootstrap" ;;
        *) return 1 ;;
    esac
    [[ "$role" == bootstrap || "$domain" != "$SITE_DOMAIN" ]] || return 1
    parent=${dest%/*}
    [[ "$parent" == "$SECURE_STATE/backups" && ${dest##*/} =~ ^move-[0-9]+-[0-9]+-[0-9]+-[a-f0-9]{6}-(failed|retired)-(state|site|bootstrap)$ ]] || return 1
    [[ ! -L "$source" && ! -L "$dest" ]] && secure_web_real_dir "$parent" >/dev/null || return 1
    if [[ -e "$source" ]]; then
        [[ ! -e "$dest" ]] || return 1
        identity=$(secure_web_tree_id "$source") || return 1
        [[ "$identity" == "$expected" ]] || return 1
        # An atomic rename is required; never allow a cross-device copy-and-delete.
        php -r '[$src,$dst]=array_slice($argv,1);
            if (file_exists($dst) || is_link($dst) || stat($src)["dev"]!==stat(dirname($dst))["dev"] || !rename($src,$dst)) exit(1);' -- "$source" "$dest" || return 1
    fi
    if [[ "$role" == site && -L "$dest/logs/access" ]]; then
        # The private archive records the link text, never the external log contents.
        local link="$dest/logs/access" reference
        secure_web_log_link "$link" "$domain" || return 1
        reference=$(mktemp "$dest/.log-reference.XXXXXX") || return 1
        readlink "$link" | secure_store_stream "$reference" || return 1
        php -r '[$ref,$link,$target]=array_slice($argv,1);
            if (!is_link($link) || readlink($link)!==$target || !rename($ref,$link)) exit(1);' \
            -- "$reference" "$link" "/usr/local/devil/logs/httpd/users/$(id -un)/$domain" || return 1
    fi
    [[ "$(secure_web_tree_id "$dest")" == "$expected" ]]
}

# Refuse to rewrite unrelated files that an operator put next to our snapshots.
secure_web_history_valid() {
    local root=$1 item name
    [[ -d "$root" && ! -L "$root" ]] || return 1
    for item in "$root"/* "$root"/.[!.]* "$root"/..?*; do
        [[ ! -L "$item" ]] || return 1
        [[ -e "$item" ]] || continue
        [[ -d "$item" && -O "$item" ]] || return 1
        name=${item##*/}
        secure_backup_name "$name" ||
          [[ "$name" =~ ^landing-[0-9]{8}-[0-9]{6}-[0-9]+-[0-9]+$ ||
             "$name" =~ ^move-[0-9]{8}-[0-9]{6}-[0-9]+-[a-f0-9]{6}-(failed|retired)-(state|site|bootstrap)$ ]] || return 1
    done
}

secure_web_encode_history() {
    local root=$1 file list
    [[ -d "$root" && ! -L "$root" ]] || return 1
    list=$(mktemp "$SECURE_STATE/.history.XXXXXX") || return 1
    find "$root" -type f -print0 > "$list" || return 1
    while IFS= read -r -d '' file; do
        secure_encoded "$file" || secure_store "$file" "$file" || return 1
    done < "$list"
    rm -f "$list"
}

secure_web_retire() {
    local task="$SECURE_STATE/website-retire.json" old ip record backup file site_id state_id parent archive log certificates
    [[ ! -L "$task" ]] || return 1
    [[ -f "$task" ]] || return 0
    old=$(secure_jq -r '.old' "$task") || return 1
    ip=$(secure_jq -r '.ip' "$task") || return 1
    backup=$(secure_jq -r '.backup' "$task") || return 1
    site_id=$(secure_jq -r '.site_id' "$task") || return 1
    state_id=$(secure_jq -r '.state_id' "$task") || return 1
    secure_web_valid "$old" && secure_backup_name "$backup" || return 1
    [[ "$old" != "$SITE_DOMAIN" && "$ip" =~ ^[0-9.]+$ && "$(cat "$(secure_web_locator)")" == "$SITE_DOMAIN" ]] || return 1
    parent="$SECURE_STATE/backups"; archive="$parent/move-$backup-retired"; log="$parent/$backup/website.log"
    [[ -d "$parent/$backup" && ! -L "$parent/$backup" && ! -L "$log" ]] || return 1
    secure_web_matches "$SITE_DOMAIN" || return 1
    record=$(secure_web_record "$old") || return 1
    if [[ -n "$record" ]]; then secure_web_matches "$old" || return 1; fi
    if [[ -d "$(secure_web_state_root)/$old" ]]; then
        secure_web_history_valid "$(secure_web_state_root)/$old/backups" || return 1
    fi
    secure_web_archive_tree "$old" site "$site_id" "$archive-site" || return 1
    secure_web_archive_tree "$old" state "$state_id" "$archive-state" || return 1
    if [[ -n "$record" ]]; then
        secure_web_matches "$old" && devil www del "$old" >> "$log" 2>&1 || return 1
    fi
    certificates=$(devil ssl www list) || return 1
    if [[ -n "$(printf '%s\n' "$certificates" | awk -v d="$old" -v ip="$ip" '$NF==d && $(NF-2)==ip {print}')" ]]; then
        devil ssl www del "$ip" "$old" >> "$log" 2>&1 || return 1
    fi
    # Move the original history, not a recursively growing copy of each prior move.
    # The current migration snapshot alone also has a verified copy in the new state.
    # Preserve the one-time migration archive at the active path without making
    # a new duplicate of this potentially large directory on every move.
    if [[ -e "$archive-state/storage-before" ]]; then
        [[ -d "$archive-state/storage-before" && ! -L "$archive-state/storage-before" &&
           ! -e "$SECURE_STATE/storage-before" && ! -L "$SECURE_STATE/storage-before" ]] || return 1
        mv -n "$archive-state/storage-before" "$SECURE_STATE/" && [[ ! -e "$archive-state/storage-before" ]] || return 1
    fi
    secure_web_history_valid "$archive-state/backups" && secure_web_history_valid "$parent" || return 1
    for file in "$archive-state/backups"/* "$archive-state/backups"/.[!.]* "$archive-state/backups"/..?*; do
        [[ -e "$file" && "${file##*/}" != "$backup" ]] || continue
        [[ ! -e "$parent/${file##*/}" && ! -L "$parent/${file##*/}" ]] || return 1
        mv -n "$file" "$parent/" && [[ ! -e "$file" ]] || return 1
    done
    secure_web_encode_history "$parent" || return 1
    rm -f "$task"
}

secure_web_save_settings() {
    secure_jq -nc --arg domain "$SITE_DOMAIN" '{site:$domain,domain:$domain}' | secure_store_stream "$SECURE_STATE/website.json" || return 1
    secure_web_remember_site
}

secure_web_write_shortcut() {
    local shortcut next
    shortcut=$(secure_web_shortcut) || return 1
    [[ ! -L "$shortcut" ]] || return 1
    if [[ -f "$shortcut" ]]; then
        grep -Fq "$(secure_web_sites_root)/$1/logs/unbound_start.sh" "$shortcut" || return 1
        secure_web_repath "$shortcut" "$(secure_web_sites_root)/$1/logs/" "$WORKDIR/" || return 1
        grep -Fq "$WORKDIR/unbound_start.sh" "$shortcut"
        return $?
    fi
    mkdir -p "${shortcut%/*}" || return 1
    next=$(mktemp "${shortcut%/*}/.unbound-start.XXXXXX") || return 1
    {
        printf '#!/bin/bash\n'
        printf 'source %q || exit 1\n' "$WORKDIR/unbound_start.sh"
        printf 'load_config && secure_init && secure_start_worker\n'
    } > "$next" || return 1
    chmod 700 "$next" && mv "$next" "$shortcut"
}

secure_web_change() {
    # Run in secure_operation's subshell, so its EXIT handler follows the new paths.
    local domain=$1 old=$SITE_DOMAIN old_state=$SECURE_STATE old_work=$WORKDIR old_file=$FILE_PATH
    local old_backup=$SECURE_BACKUP old_tls=$TLS_SERVER_NAME old_site=${WORKDIR%/logs}
    local new_site new_state ip record file stopped=0 new_core=0 site_id state_id candidate_site= candidate_state=
    local failure='网站迁移未完成。' shortcut shortcut_changed=0 archive bootstrap
    secure_web_valid "$domain" || return 1
    if [[ "$domain" == "$old" ]]; then
        [[ -f "$SECURE_STATE/website-retire.json" ]] || return 0
        secure_web_retire && secure_backup && secure_backups_refresh
        return $?
    fi
    [[ ! -e "$SECURE_STATE/website-retire.json" ]] || { echo '请先重试当前域名，完成上次迁移。' >&2; return 1; }
    new_site="$(secure_web_sites_root)/$domain"; new_state="$(secure_web_state_root)/$domain"
    [[ -z "${SALKSD_STATE_DIR:-}" && "$old_site" == "$(secure_web_sites_root)/$old" && "$old_state" == "$(secure_web_state_root)/$old" ]] || {
        echo '自定义状态目录不支持自动搬迁。' >&2; return 1;
    }
    [[ ! -e "$new_site" && ! -L "$new_site" && ! -e "$new_state" && ! -L "$new_state" ]] || {
        echo '目标目录已存在；未覆盖，请先检查其用途。' >&2; return 1;
    }
    record=$(secure_web_record "$domain") || return 1
    [[ -z "$record" ]] && secure_web_matches "$old" || { echo '目标已登记或源站点根目录不匹配。' >&2; return 1; }
    site_id=$(secure_web_tree_id "$old_site") && state_id=$(secure_web_tree_id "$old_state") || return 1
    shortcut=$(secure_web_shortcut) || return 1
    [[ ! -L "$shortcut" && ! -d "$shortcut" ]] || return 1
    if [[ -e "$shortcut" ]]; then grep -Fq "$old_work/unbound_start.sh" "$shortcut" || return 1; fi
    [[ ! -e "$old_work/access" || -L "$old_work/access" ]] || return 1
    [[ ! -e "$old_state/storage-before" || -d "$old_state/storage-before" ]] || return 1
    [[ -f "$old_work/keepalive.conf" && -f "$old_work/unbound_start.sh" && -s "$old_state/server.json" ]] || return 1
    [[ -s "$old_file/.salksd-data/bundle.json" && -s "$old_backup/site.tgz" ]] || return 1
    secure_read "$old_backup/site.tgz" | tar -tzf - >/dev/null || return 1
    secure_jq -e --arg key "$(printf '%s' "$SECURE_TOKEN" | openssl dgst -sha256 -r | awk '{print $1}')" \
        '.token_hash==$key' "$old_file/.salksd-data/bundle.json" >/dev/null || return 1
    for file in "$old_site"/* "$old_site"/.[!.]* "$old_site"/..?*; do
        [[ -e "$file" ]] || continue
        [[ "$file" == "$old_site/logs" || "$file" == "$old_site/public_html" ]] || {
            echo '网站根目录含额外内容，未自动搬迁；请先确认这些内容的用途。' >&2; return 1;
        }
    done
    secure_web_history_valid "$old_state/backups" || {
        echo '备份目录中有未识别的内容，已停止迁移，未转换这些文件。' >&2; return 1;
    }
    [[ ! -e "$old_state/port-transaction" ]] || return 1
    [[ ! -f "$old_file/.salksd-data/rescue-paused" ]] || { echo '服务已暂停，请先解除救机暂停再迁移。' >&2; return 1; }
    ip=$(devil vhost list | awk '/^[0-9]+\./ {if (!ip) ip=$1} END {print ip}') || return 1
    [[ "$ip" =~ ^[0-9.]+$ ]] || return 1
    secure_web_dns "$domain" "$ip" || { echo "DNS 须指向网站 IP $ip；当前暂不支持 AAAA。" >&2; return 1; }
    # A fixed, explicit transaction body lets the failure path retain the old core
    # until the candidate has been checked, and never restore an old domain after commit.
    if {
        failure='新网站创建失败。'
        devil www add "$domain" php "$new_site" >> "$old_backup/website.log" 2>&1 &&
        secure_web_matches "$domain" && candidate_site=$(secure_web_tree_id "$new_site") &&
        [[ ! -e "$new_site/logs/access" || -L "$new_site/logs/access" ]] &&
        mkdir -p "$new_site/public_html" &&
        cp "$old_file/index.html" "$new_site/public_html/index.html" &&
        chmod 644 "$new_site/public_html/index.html" &&
        { failure='新网站 HTTPS 申请或验证失败。'; secure_web_issue "$domain" "$ip" "$new_site/public_html"; } &&
        { failure='复制服务与私有状态失败。';
          mkdir -m 700 "$new_state" && candidate_state=$(secure_web_tree_id "$new_state") &&
          (tar -cf - --exclude=./operation.lock --exclude=./backups --exclude=./storage-before --exclude='./subscriptions-*' --exclude='./.http.*' -C "$old_state" . | tar -xpf - -C "$new_state") &&
          mkdir -m 700 "$new_state/backups" && cp -Rp "$old_backup" "$new_state/backups/" &&
          diff -qr "$old_backup" "$new_state/backups/${old_backup##*/}" > "$new_state/copy-check.log" 2>&1 &&
          rm -f "$new_state/copy-check.log" &&
          mkdir -m 700 "$new_state/operation.lock" &&
          mkdir -p "$new_site/logs" "$new_site/.stage-html" &&
          (tar -cf - --exclude=./access -C "$old_work" . | tar -xpf - -C "$new_site/logs") &&
          (tar -cf - -C "$old_file" . | tar -xpf - -C "$new_site/.stage-html"); } &&
        { secure_web_use "$domain" && cd "$WORKDIR" &&
          SECURE_BACKUP="$new_state/backups/${old_backup##*/}" &&
          FILE_PATH="$new_site/.stage-html" &&
          { secure_jq -nc --arg d "$domain" '{site:$d,domain:$d}' | secure_store_stream "$new_state/website.json"; }; } &&
        { failure='新目录中的身份、证书或配置验证失败。';
          secure_web_proxy_certificate "$old" && secure_write_keepalive &&
          secure_web_repath "$SECURE_STATE/server.json" "$old_work/" "$WORKDIR/" &&
          secure_prepare_certificate && secure_read "$SECURE_STATE/server.json" > "$CONFIG_FILE" &&
          secure_shares_apply "$CONFIG_FILE" && download_unbound_binary &&
          "$UNBOUND_EXEC" check -c "$CONFIG_FILE" > "$SECURE_BACKUP/website-check.log" 2>&1 &&
          SALKSD_PUBLISH_CONFIG="$CONFIG_FILE" SALKSD_STAGE_ONLY=1 secure_publish; } &&
        { failure='停止旧核心失败。';
          secure_web_use "$old" && cd "$WORKDIR" && stopped=1 && secure_stop_managed; } &&
        { failure='新目录中的核心启动失败。';
          secure_web_use "$domain" && cd "$WORKDIR" && FILE_PATH="$new_site/.stage-html" &&
          SECURE_BACKUP="$new_state/backups/${old_backup##*/}" &&
          secure_load_keepalive "$WORKDIR/keepalive.conf" && secure_start_core && new_core=1 &&
          secure_capture_config "$CONFIG_FILE" && secure_publish && secure_refresh_legacy; } &&
        { failure='新网站发布失败。';
          [[ ! -e "$new_state/website-bootstrap" ]] &&
          chmod 755 "$new_site/.stage-html" &&
          mv "$new_site/public_html" "$new_state/website-bootstrap" &&
          mv "$new_site/.stage-html" "$new_site/public_html" && FILE_PATH="$new_site/public_html" &&
          secure_web_issue "$domain" "$ip" "$FILE_PATH" &&
          secure_web_matches "$domain" && secure_web_matches "$old" &&
          [[ "$(secure_web_tree_id "$old_site")" == "$site_id" && "$(secure_web_tree_id "$old_state")" == "$state_id" ]] &&
          secure_jq -nc --arg old "$old" --arg ip "$ip" --arg backup "${old_backup##*/}" \
            --arg site "$site_id" --arg state "$state_id" '{old:$old,ip:$ip,backup:$backup,site_id:$site,state_id:$state}' |
            secure_store_stream "$SECURE_STATE/website-retire.json" &&
          bootstrap=$(secure_web_tree_id "$new_state/website-bootstrap") &&
          secure_web_archive_tree "$domain" bootstrap "$bootstrap" "$new_state/backups/move-${old_backup##*/}-retired-bootstrap" &&
          printf '%s\n' "$SECURE_BACKUP" > "$SECURE_STATE/last-backup" &&
          secure_web_write_shortcut "$old" && shortcut_changed=1 && secure_web_save_settings; }
    }; then
        # From this point recovery keeps the new website and current TLS identity.
        worker_stopped=1
        secure_cleanup_runtime
        for file in "$WORKDIR/error.log" "$WORKDIR/keepalive.log" "$SECURE_STATE/share-sync.log" \
                    "$SECURE_STATE/wake-operation.log" "$SECURE_STATE/panel-operation.log"; do
            [[ ! -f "$file" ]] || { secure_store "$file" "$SECURE_BACKUP/${file##*/}.stored" && rm -f "$file"; } || return 1
        done
        if ! secure_web_retire; then
            echo '新网站和核心已运行，旧站点退役未完成；重试更换到当前域名可继续收尾。' >&2
            return 1
        fi
        secure_backup || return 1
        secure_backups_refresh || :
        printf '网站、证书和私有状态已迁到 https://%s/；请将客户端订阅的域名替换为新域名。\n' "$domain"
        printf '恢复备份：%s\n' "$SECURE_BACKUP"
        return 0
    fi
    # Before commit the original installation still owns the service.
    if (( new_core )); then secure_stop_managed || { echo '无法停止候选核心，保留两个目录等待检查。' >&2; return 1; }; fi
    if (( stopped )); then
        [[ ! -x "$new_site/logs/unbound" ]] || cp "$new_site/logs/unbound" "$old_work/unbound"
    fi
    secure_web_use "$old"; cd "$WORKDIR" || return 1
    SECURE_BACKUP=$old_backup; TLS_SERVER_NAME=$old_tls
    if (( stopped )); then
        secure_load_keepalive "$WORKDIR/keepalive.conf" && secure_prepare_certificate &&
          secure_read "$SECURE_STATE/server.json" > "$CONFIG_FILE" &&
          { [[ -x "$UNBOUND_EXEC" ]] || download_unbound_binary; } && secure_start_core && secure_cleanup_runtime || {
            echo '迁移失败且原核心自动恢复未完成；请检查备份。' >&2;
        }
        worker_stopped=1
    fi
    shortcut=$(secure_web_shortcut)
    if (( shortcut_changed )); then
        if [[ -f "$old_backup/launcher" ]]; then
            secure_read "$old_backup/launcher" > "$shortcut" && chmod 700 "$shortcut" || return 1
        else
            secure_web_write_shortcut "$domain" || return 1
        fi
    fi
    archive="$old_state/backups/move-${old_backup##*/}-failed"
    if [[ -n "$candidate_site" ]]; then
        secure_web_matches "$domain" && secure_web_archive_tree "$domain" site "$candidate_site" "$archive-site" &&
          devil www del "$domain" >> "$old_backup/website.log" 2>&1 && secure_web_encode_history "$archive-site" ||
          echo '候选网站归档或解绑未完成，请检查操作前备份。' >&2
    fi
    if [[ -n "$candidate_state" ]]; then
        secure_web_archive_tree "$domain" state "$candidate_state" "$archive-state" && secure_web_encode_history "$archive-state" ||
            echo '候选私有目录归档未完成。' >&2
    fi
    secure_jq -nc --arg error "$failure" '{error:$error}' > "$FILE_PATH/.salksd-data/website-status.json"
    printf '%s 原入口尚未切换。\n' "$failure" >&2
    return 1
}
