#!/bin/bash
# The platform has exactly three registration slots. TCP and UDP are distinct.
# Callers serialize all mutations with the existing operation.lock.

secure_ports_rows() {
    local port proto description count=0
    local -A seen=()
    while read -r port proto description; do
        [[ "$port" =~ ^[0-9]+$ && "$proto" =~ ^(tcp|udp)$ ]] || continue
        (( 10#$port >= 1 && 10#$port <= 65535 )) || return 1
        port=$((10#$port))
        [[ -z "${seen[$proto:$port]:-}" ]] || return 1
        seen[$proto:$port]=1
        ((count+=1))
        (( count <= 3 )) || return 1
        printf '%s %s\n' "$proto" "$port"
    done <<< "$1"
}

secure_port_snapshot() {
    local raw
    raw=$(devil port list) || return 1
    secure_ports_rows "$raw"
}

secure_ports_has() {
    local haystack=$1 wanted=$2 line
    while IFS= read -r line; do [[ "$line" != "$wanted" ]] || return 0; done <<< "$haystack"
    return 1
}

secure_ports_valid() {
    local proto port extra count=0
    local -A seen=()
    while read -r proto port extra; do
        [[ -n "$proto" ]] || continue
        [[ "$proto" =~ ^(tcp|udp)$ && "$port" =~ ^[1-9][0-9]{0,4}$ && -z "$extra" ]] || return 1
        (( port <= 65535 )) || return 1
        [[ -z "${seen[$proto:$port]:-}" ]] || return 1
        seen[$proto:$port]=1
        ((count+=1))
    done <<< "$1"
    (( count >= 1 && count <= 3 ))
}

secure_core_ports() {
    secure_jq -er '[.inbounds[] | select(.type=="vless" or .type=="tuic" or .type=="hysteria2") |
      {proto:(if .type=="vless" then "tcp" else "udp" end),port:.listen_port}] |
      if length!=3 or any(.[]; (.port|type)!="number" or .port<1 or .port>65535 or (.port|floor)!=.port)
      then error("invalid required ports") else .[] | "\(.proto) \(.port)" end' "$1"
}

secure_ports_listeners() {
    local pid=$1 rows
    rows=$(sockstat -46l) || return 1
    awk -v pid="$pid" '$3==pid && $5 ~ /^(tcp|udp)[46]*$/ {
        proto=$5; sub(/[46]+$/,"",proto); port=$6; sub(/^.*:/,"",port)
        if (port ~ /^[0-9]+$/) print proto " " port
    }' <<< "$rows"
}

secure_ports_wait() {
    local pid=$1 required=$2 attempt current line ready
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] && secure_ports_valid "$required" || return 1
    for attempt in {1..10}; do
        kill -0 "$pid" 2>/dev/null || return 1
        current=$(secure_ports_listeners "$pid") || return 1
        ready=1
        while IFS= read -r line; do
            [[ -z "$line" ]] || secure_ports_has "$current" "$line" || ready=0
        done <<< "$required"
        (( ready == 0 )) || return 0
        sleep 1
    done
    secure_launch_error core-start || :
    echo '核心未就绪：未发现所有目标监听，停止本次启动。' >&2
    return 1
}

secure_ports_discard() {
    local journal="$SECURE_STATE/port-transaction"
    [[ -d "$journal" && ! -L "$journal" ]] || return 1
    rm -f -- "$journal/before" "$journal/raw" "$journal/added" "$journal/removed" "$journal/ready" || return 1
    rmdir "$journal"
}

secure_ports_restore() {
    local journal="$SECURE_STATE/port-transaction" before current proto port line description old_port old_proto rest failed=0
    [[ -e "$journal" || -L "$journal" ]] || return 0
    [[ -d "$journal" && ! -L "$journal" ]] || return 1
    # No mutation is attempted until all journal files and ready have been written.
    [[ -f "$journal/ready" ]] || { secure_ports_discard; return $?; }
    before=$(cat "$journal/before") || return 1
    while read -r proto port; do
        [[ -n "$proto" ]] || continue
        secure_ports_valid "$proto $port" || return 1
        current=$(secure_port_snapshot) || return 1
        if ! secure_ports_has "$before" "$proto $port" && secure_ports_has "$current" "$proto $port"; then
            devil port del "$proto" "$port" >/dev/null 2>&1 || failed=1
        fi
    done < "$journal/added"
    while read -r proto port; do
        [[ -n "$proto" ]] || continue
        secure_ports_valid "$proto $port" || return 1
        current=$(secure_port_snapshot) || return 1
        if secure_ports_has "$before" "$proto $port" && ! secure_ports_has "$current" "$proto $port"; then
            description=''
            while read -r old_port old_proto rest; do
                if [[ "$old_port" == "$port" && "$old_proto" == "$proto" ]]; then description=$rest; break; fi
            done < "$journal/raw"
            if [[ -n "$description" ]]; then
                devil port add "$proto" "$port" "$description" >/dev/null 2>&1 || failed=1
            else
                devil port add "$proto" "$port" >/dev/null 2>&1 || failed=1
            fi
        fi
    done < "$journal/removed"
    current=$(secure_port_snapshot) || return 1
    while IFS= read -r line; do [[ -z "$line" ]] || secure_ports_has "$current" "$line" || failed=1; done <<< "$before"
    # An unrelated concurrent edit is reported, never deleted by reconciliation.
    while IFS= read -r line; do [[ -z "$line" ]] || secure_ports_has "$before" "$line" || failed=1; done <<< "$current"
    if (( failed )); then
        secure_launch_error port-restore || :
        echo '端口登记恢复未完成，已保留恢复记录；请重试并检查平台登记。' >&2
        return 1
    fi
    secure_ports_discard
}

secure_ports_prepare() {
    local required=$1 journal="$SECURE_STATE/port-transaction" raw before current line proto port count=0 missing=0 remove_count
    [[ "${SALKSD_OPERATION_HELD:-0}" == 1 ]] || return 1
    secure_ports_valid "$required" || return 1
    secure_ports_restore || return 1
    raw=$(devil port list) || { secure_launch_error port-register || :; return 1; }
    before=$(secure_ports_rows "$raw") || return 1
    (umask 077; mkdir "$journal") || return 1
    chmod 700 "$journal" || return 1
    printf '%s\n' "$raw" > "$journal/raw" || return 1
    printf '%s\n' "$before" > "$journal/before" || return 1
    : > "$journal/added"; : > "$journal/removed"
    chmod 600 "$journal/raw" "$journal/before" "$journal/added" "$journal/removed" || return 1
    : > "$journal/ready" || return 1
    while IFS= read -r line; do [[ -z "$line" ]] || ((count+=1)); done <<< "$before"
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        if ! secure_ports_has "$before" "$line"; then ((missing+=1)); fi
    done <<< "$required"
    remove_count=$((count + missing - 3))
    while read -r proto port; do
        (( remove_count > 0 )) || break
        [[ -n "$proto" ]] || continue
        secure_ports_has "$required" "$proto $port" && continue
        # Write intent first, so even an interrupted devil command can be undone.
        printf '%s %s\n' "$proto" "$port" >> "$journal/removed" || return 1
        devil port del "$proto" "$port" >/dev/null 2>&1 || { secure_launch_error port-register || :; return 1; }
        ((remove_count-=1)) || :
    done <<< "$before"
    (( remove_count <= 0 )) || return 1
    while read -r proto port; do
        [[ -n "$proto" ]] || continue
        current=$(secure_port_snapshot) || return 1
        secure_ports_has "$current" "$proto $port" && continue
        printf '%s %s\n' "$proto" "$port" >> "$journal/added" || return 1
        devil port add "$proto" "$port" >/dev/null 2>&1 || { secure_launch_error port-register || :; return 1; }
        current=$(secure_port_snapshot) || return 1
        secure_ports_has "$current" "$proto $port" || { secure_launch_error port-register || :; return 1; }
    done <<< "$required"
}

secure_ports_with() (
    # The only additional process is this bounded transaction subshell; no daemon.
    umask 077
    local required=$1 policy=$2 own_lock=0 status
    shift 2
    [[ "$policy" == restore || "$policy" == keep ]] || exit 1
    secure_init || exit 1
    if [[ "${SALKSD_OPERATION_HELD:-0}" != 1 ]]; then
        mkdir "$SECURE_STATE/operation.lock" 2>/dev/null || exit 1
        own_lock=1
    fi
    local SALKSD_OPERATION_HELD=1
    trap 'status=$?; secure_ports_restore || status=1
        if (( own_lock )); then rmdir "$SECURE_STATE/operation.lock" 2>/dev/null || status=1; fi
        exit "$status"' EXIT
    trap 'exit 130' HUP INT TERM
    secure_ports_prepare "$required" || exit 1
    "$@" || exit $?
    if [[ "$policy" == keep ]]; then secure_ports_discard; else secure_ports_restore; fi
)

secure_install_ports() {
    local choice current proto port attempt required fixed=0
    SALKSD_INSTALL_PORT_MODE=restore
    current=$(secure_port_snapshot) || return 1
    if [[ ! -s "$SECURE_STATE/identity.json" ]]; then
        reading '是否保留安装前的端口登记？默认保留【Y/n】: ' choice
        case "${choice:-y}" in [Yy]) ;; [Nn]) SALKSD_INSTALL_PORT_MODE=keep ;; *) echo '无效的端口保留选项。' >&2; return 1 ;; esac
    fi
    # Reinstallations keep the saved listening ports. A fresh retained-port
    # installation allocates its own ports rather than reusing another app's.
    if [[ -n "${VLESS_PORT:-}" && -n "${TUIC_PORT:-}" && -n "${HY2_PORT:-}" ]]; then
        fixed=1
    elif [[ "$SALKSD_INSTALL_PORT_MODE" == keep ]]; then
        while read -r proto port; do
            if [[ "$proto" == tcp && -z "${VLESS_PORT:-}" ]]; then VLESS_PORT=$port; fi
            if [[ "$proto" == udp ]]; then
                if [[ -z "${TUIC_PORT:-}" ]]; then TUIC_PORT=$port
                elif [[ -z "${HY2_PORT:-}" ]]; then HY2_PORT=$port; fi
            fi
        done <<< "$current"
    fi
    local saved_v=${VLESS_PORT:-} saved_t=${TUIC_PORT:-} saved_h=${HY2_PORT:-}
    # Keep binary execution enablement; do not disconnect SSH with a live lease.
    devil binexec on >/dev/null 2>&1 || return 1
    for attempt in {1..30}; do
        VLESS_PORT=${saved_v:-$(shuf -i 10000-65535 -n 1)}
        TUIC_PORT=${saved_t:-$(shuf -i 10000-65535 -n 1)}
        HY2_PORT=${saved_h:-$(shuf -i 10000-65535 -n 1)}
        [[ "$TUIC_PORT" != "$HY2_PORT" ]] || { (( fixed == 0 )) && continue; return 1; }
        required=$(printf 'tcp %s\nudp %s\nudp %s\n' "$VLESS_PORT" "$TUIC_PORT" "$HY2_PORT")
        if secure_ports_prepare "$required"; then
            export VLESS_PORT TUIC_PORT HY2_PORT
            purple "reality使用的端口: $VLESS_PORT"
            purple "tuic和hy2分别使用的UDP端口: $TUIC_PORT 和 $HY2_PORT"
            return 0
        fi
        secure_ports_restore || return 1
        (( fixed == 0 )) || return 1
    done
    return 1
}
