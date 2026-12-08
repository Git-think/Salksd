#!/bin/bash
# Account-wide process admission. Counts include short-lived measurement processes.
# Keep three of the hosting account's 20 slots for SSH and emergency control.
secure_process_count() {
    local rows pid count=0
    rows=$(LC_ALL=C ps -U "$UID" -o pid= 2>/dev/null) || return 1
    while read -r pid; do
        [[ "$pid" =~ ^[0-9]+$ ]] || return 1
        ((count+=1))
    done <<< "$rows"
    (( count > 0 )) || return 1
    SALKSD_PROCESS_COUNT=$count
}

secure_launch_error() {
    local reason=$1 count=${2:-0} stamp directory="${FILE_PATH:-}/.salksd-data"
    case "$reason" in process-limit|process-count|core-start|worker-start|share-watch|paused|port-register|port-restore) ;; *) return 1 ;; esac
    printf -v stamp '%(%s)T' -1
    # Builtins only: recording an exhausted-process failure must not fork.
    if [[ -d "$directory" && ! -L "$directory/launch-error.json" ]]; then
        printf '{"status":"failed","reason":"%s","count":%s,"ceiling":17,"checked_at":%s}\n' \
          "$reason" "$count" "$stamp" > "$directory/launch-error.json"
    fi
}

secure_process_guard() {
    local slots=${1:-5}
    [[ "$slots" =~ ^[1-6]$ ]] || return 1
    if ! secure_process_count; then
        secure_launch_error process-count
        printf '%s\n' '无法可靠统计本账号进程，停止启动；保留 SSH 救机空间。' >&2
        return 1
    fi
    if (( SALKSD_PROCESS_COUNT + slots > 17 )); then
        secure_launch_error process-limit "$SALKSD_PROCESS_COUNT"
        printf '进程余量不足：当前 %s，启动预留 %s，上限 20，另保留 3 个 SSH/救机名额；未启动。\n' \
          "$SALKSD_PROCESS_COUNT" "$slots" >&2
        return 1
    fi
}

secure_rescue_rows() {
    # Called only in process substitution: replace that child rather than fork a pipeline.
    LC_ALL=C exec ps -U "$UID" -o pid= -o ppid= -o comm= -o lstart= -o args=
}

secure_rescue_snapshot() {
    local pid parent name day month date clock year args executable path rest role seen=0 line
    local -a rows=()
    while read -r pid parent name day month date clock year args; do
        [[ "$pid" =~ ^[0-9]+$ && "$parent" =~ ^[0-9]+$ && -n "$name" ]] || continue
        role=other
        read -r executable path rest <<< "$args"
        if [[ "${executable##*/}" == bash && "$path" == "$WORKDIR/unbound_start.sh" ]]; then role=service; fi
        rows+=("$pid $parent ${name##*/} $role $day $month $date $clock $year")
        [[ "$pid" != "$BASHPID" ]] || seen=1
    done < <(secure_rescue_rows 2>/dev/null)
    (( seen == 1 )) || return 1
    SALKSD_RESCUE_ROWS=("${rows[@]}")
    printf -v SALKSD_RESCUE_AT '%(%s)T' -1
}

secure_rescue_targets() {
    local scope=$1 pid parent name role row changed=1 core=0 line start core_start=''
    local -a parts=()
    local -A parents=() names=() roles=() starts=() protected=() selected=()
    for row in "${SALKSD_RESCUE_ROWS[@]}"; do
        read -r pid parent name role start <<< "$row"
        parents[$pid]=$parent; names[$pid]=$name; roles[$pid]=$role; starts[$pid]=$start
        if [[ "$name" == sshd* || "$name" == php-fpm* || "$name" == ps ]]; then protected[$pid]=1; fi
    done
    protected[$BASHPID]=1; protected[$$]=1
    # Preserve login shells directly below an SSH session, plus our own ancestors.
    for pid in "${!parents[@]}"; do
        parent=${parents[$pid]}
        if [[ "${names[$parent]:-}" == sshd* && "${names[$pid]}" =~ ^(bash|sh|zsh|csh|tcsh|fish)$ ]]; then protected[$pid]=1; fi
    done
    pid=$BASHPID
    while [[ -n "${parents[$pid]:-}" && "${parents[$pid]}" != 0 && -z "${protected[${parents[$pid]}]:-}" ]]; do
        pid=${parents[$pid]}; protected[$pid]=1
    done
    # Lease metadata contains no secrets; read its PID with shell builtins.
    if [[ -f "$SECURE_STATE/core-lease" ]]; then
        while IFS= read -r line; do
            if [[ "$line" =~ \"pid\"[[:space:]]*:[[:space:]]*([0-9]+) ]]; then core=${BASH_REMATCH[1]}; fi
            if [[ "$line" =~ \"start\"[[:space:]]*:[[:space:]]*\"([^\"]+)\" ]]; then
                read -r -a parts <<< "${BASH_REMATCH[1]}"; core_start="${parts[*]}"
            fi
        done < "$SECURE_STATE/core-lease"
    fi
    for pid in "${!parents[@]}"; do
        [[ -z "${protected[$pid]:-}" ]] || continue
        if [[ "$scope" == account || "${roles[$pid]}" == service || ( "$pid" == "$core" && "${names[$pid]}" == unbound && -n "$core_start" && "${starts[$pid]}" == "$core_start" ) ]]; then selected[$pid]=1; fi
    done
    # Include descendants of this worker/its tasks without crossing protected sessions.
    while (( changed )); do
        changed=0
        for pid in "${!parents[@]}"; do
            [[ -z "${protected[$pid]:-}" && -z "${selected[$pid]:-}" ]] || continue
            parent=${parents[$pid]}
            if [[ "$parent" == "$BASHPID" || -n "${selected[$parent]:-}" ]]; then selected[$pid]=1; changed=1; fi
        done
    done
    SALKSD_RESCUE_TARGETS=("${!selected[@]}")
}

secure_rescue_poll() {
    local data="$FILE_PATH/.salksd-data" scope id created extra now pid pass total=0 inspected=0 status
    [[ -s "$data/rescue.request" && ! -L "$data/rescue.request" ]] || return 0
    { IFS= read -r scope; IFS= read -r id; IFS= read -r created; IFS= read -r extra || :; } < "$data/rescue.request"
    printf -v now '%(%s)T' -1
    [[ "$scope" == service || "$scope" == account ]] || return 1
    [[ "$id" =~ ^[a-f0-9]{32}$ && "$created" =~ ^[0-9]{10}$ && -z "$extra" ]] || return 1
    (( created >= now - 120 && created <= now + 10 )) || return 1
    [[ "${SALKSD_RESCUE_DONE:-}" != "$id" ]] || return 0
    [[ ! -L "$data/rescue-paused" && ! -L "$data/rescue-result.json" ]] || return 1
    SALKSD_RESCUE_DONE=$id
    # Pause first, including automatic subscription wake. No config/credential removal.
    printf '%s\n' "$id" > "$data/rescue-paused"
    secure_launch_error paused
    for pass in 1 2 3; do
        # Never signal stale cached PIDs: they may have been reassigned to an SSH session.
        secure_rescue_snapshot || break
        inspected=1
        secure_rescue_targets "$scope"
        ((${#SALKSD_RESCUE_TARGETS[@]})) || break
        # Freeze the selected parents and children before killing, reducing respawn races.
        for pid in "${SALKSD_RESCUE_TARGETS[@]}"; do kill -STOP -- "$pid" 2>/dev/null || :; done
        for pid in "${SALKSD_RESCUE_TARGETS[@]}"; do
            if kill -KILL -- "$pid" 2>/dev/null; then ((total+=1)); fi
        done
    done
    printf -v now '%(%s)T' -1
    status=failed; (( inspected == 0 )) || status=completed
    printf '{"id":"%s","scope":"%s","status":"%s","checked_at":%s,"signalled":%s,"paused":true}\n' \
      "$id" "$scope" "$status" "$now" "$total" > "$data/rescue-result.json"
    # A completed nonce is never repeated, even if removing the mailbox fails.
    : > "$data/rescue.request"
}
