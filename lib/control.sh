#!/usr/bin/env bash
# NmapReconFlow - Live pause, resume and speed controls
#
# Keys are read from /dev/tty by a small background reader while a tool waits.
# The main shell consumes them from a private file. No key is read while a
# sudo password can be asked.
#
#   p pause    c continue    1 stealth (slow)   2 normal   3 aggressive   ? help   q stop

CONTROL_ACTIVE=false
CONTROL_ALLOWED=true
CONTROL_PAUSED=false
CONTROL_PAUSE_TOTAL=0
CONTROL_PAUSE_STARTED=0
CONTROL_STOP_REQUESTED=false
CONTROL_READER_PID=""
CONTROL_KEYS_FILE=".nmapReconFlow.keys"
CONTROL_RUN_FILE=".nmapReconFlow.run"

control_available() {
    [ "${LIVE_CONTROLS:-true}" = "true" ] || return 1
    [ "${AUTOPILOT:-false}" = "true" ] && return 1
    [ "${CONTROL_ALLOWED:-true}" = "true" ] || return 1
    ${IS_TTY:-false} || return 1
    [ -r /dev/tty ] || return 1
    return 0
}

control_active() {
    ${CONTROL_ACTIVE:-false}
}

control_init() {
    CONTROL_ACTIVE=false
    CONTROL_PAUSED=false
    CONTROL_PAUSE_TOTAL=0
    CONTROL_PAUSE_STARTED=0
    CONTROL_STOP_REQUESTED=false
    CONTROL_READER_PID=""
    control_available || return 0
    : > "${CONTROL_KEYS_FILE}" 2>/dev/null || return 0
    printf 'running\n' > "${CONTROL_RUN_FILE}" 2>/dev/null || return 0
    CONTROL_ACTIVE=true
    printf 'Live controls: p pause · c continue · 1 slow · 2 normal · 3 fast · ? help · q stop\n'
    printf 'Controls work while a scan runs. Saved results are never deleted.\n'
    progress_event run control "enabled"
}

control_shutdown() {
    _control_stop_reader
    rm -f "${CONTROL_KEYS_FILE}" "${CONTROL_RUN_FILE}" 2>/dev/null
    CONTROL_ACTIVE=false
    CONTROL_PAUSED=false
}

_control_reader() {
    local ch
    while :; do
        if IFS= read -rsn1 -t 1 ch < /dev/tty; then
            printf '%s' "$ch" >> "${CONTROL_KEYS_FILE}" 2>/dev/null || :
        else
            [ -r /dev/tty ] || break
            sleep 0.1
        fi
    done
    # The terminal went away. Never leave a scan frozen with no way to resume.
    if [ "$(cat "${CONTROL_RUN_FILE}" 2>/dev/null)" = "paused" ]; then
        printf 'c' >> "${CONTROL_KEYS_FILE}" 2>/dev/null || :
    fi
}

_control_start_reader() {
    ${CONTROL_ACTIVE:-false} || return 0
    [ -n "${CONTROL_READER_PID:-}" ] && return 0
    _control_reader &
    CONTROL_READER_PID=$!
}

_control_stop_reader() {
    [ -n "${CONTROL_READER_PID:-}" ] || return 0
    kill "${CONTROL_READER_PID}" 2>/dev/null
    wait "${CONTROL_READER_PID}" 2>/dev/null
    CONTROL_READER_PID=""
}

# Stop or continue every scan process group we started. The watchdog and the
# reader are not in this map, so they keep working.
_control_signal_pids() {
    local sig="$1" pid
    for pid in "${!CONTROL_PIDS[@]}"; do
        _kill_tree "$pid" "$sig"
    done
}

control_pause() {
    ${CONTROL_ACTIVE:-false} || return 0
    ${CONTROL_PAUSED} && return 0
    CONTROL_PAUSED=true
    CONTROL_PAUSE_STARTED="$(date +%s)"
    printf 'paused\n' > "${CONTROL_RUN_FILE}" 2>/dev/null || true
    _control_signal_pids STOP
    progress_control_note pause "at=$(progress_now_clock)"
    printf 'State: Paused at %s. The current scan is frozen. Saved files are unchanged. Press c to continue.\n' \
        "$(progress_now_clock)"
    render_dashboard
}

control_resume() {
    ${CONTROL_ACTIVE:-false} || return 0
    ${CONTROL_PAUSED} || return 0
    local now paused_seconds
    now="$(date +%s)"
    paused_seconds=$((now - CONTROL_PAUSE_STARTED))
    [ "$paused_seconds" -lt 0 ] && paused_seconds=0
    CONTROL_PAUSE_TOTAL=$((CONTROL_PAUSE_TOTAL + paused_seconds))
    CONTROL_PAUSED=false
    printf 'running\n' > "${CONTROL_RUN_FILE}" 2>/dev/null || true
    _control_signal_pids CONT
    progress_control_note resume "paused_seconds=${paused_seconds}"
    printf 'State: Running. Continued at %s after a %s second pause.\n' \
        "$(progress_now_clock)" "$paused_seconds"
    render_dashboard
}

control_paused_seconds() {
    local total="${CONTROL_PAUSE_TOTAL:-0}"
    if ${CONTROL_PAUSED:-false}; then
        total=$((total + $(date +%s) - CONTROL_PAUSE_STARTED))
    fi
    printf '%s' "$total"
}

# Seconds spent running since $1, with paused time removed.
control_elapsed_active() {
    local start="$1" now elapsed
    now="$(date +%s)"
    elapsed=$((now - start))
    elapsed=$((elapsed - $(control_paused_seconds)))
    [ "$elapsed" -lt 0 ] && elapsed=0
    printf '%s' "$elapsed"
}

control_speed_description() {
    case "$1" in
        stealth)    printf 'about 100 packets per second: least load, slowest' ;;
        normal)     printf 'about 500 packets per second: balanced' ;;
        aggressive) printf 'about 5000 packets per second: most load, can disturb fragile systems or trigger alarms' ;;
        *)          printf 'unknown speed' ;;
    esac
}

control_speed_label() {
    printf '%s (%s packets/s)' "${SCAN_PROFILE:-normal}" "${NMAP_MAX_RATE:-?}"
}

control_change_speed() {
    local new="$1" old="${SCAN_PROFILE:-normal}"
    if [ "$old" = "$new" ]; then
        printf 'Speed is already %s (%s).\n' "$new" "$(control_speed_description "$new")"
        return 0
    fi
    set_speed_profile "$new" || return 1
    printf 'Speed: %s -> %s at %s. Next step: -T%s, max %s packets/s, %s. The current step keeps its setting.\n' \
        "$old" "$new" "$(progress_now_clock)" "$NMAP_TIMING" "$NMAP_MAX_RATE" \
        "$(control_speed_description "$new")"
    progress_event run speed "from=${old};to=${new};timing=${NMAP_TIMING};rate=${NMAP_MAX_RATE}"
    progress_snapshot "${PROGRESS_RUN_STATE:-running}"
    render_dashboard
}

control_show_help() {
    printf '%s\n' 'Live controls:'
    printf '%s\n' '  p  pause: freeze the current scan and its time limit'
    printf '%s\n' '  c  continue after a pause'
    printf '%s\n' '  1  stealth: about 100 packets/s, least load, slowest'
    printf '%s\n' '  2  normal: about 500 packets/s, balanced'
    printf '%s\n' '  3  aggressive: about 5000 packets/s, most load, can disturb fragile systems'
    printf '%s\n' '  ?  show this help'
    printf '%s\n' '  q  stop this run. Saved files are kept; the current step stays unfinished.'
    printf '%s\n' 'A speed change takes effect at the next scan step. A running scan keeps its rate.'
}

control_request_stop() {
    CONTROL_STOP_REQUESTED=true
    printf 'Stopping. The current step will not finish. Saved files are kept.\n'
    progress_event run stop "requested"
    cleanup_and_exit 130 "Stopped by you"
}

control_handle_key() {
    case "$1" in
        p|P) control_pause ;;
        c|C) control_resume ;;
        1)   control_change_speed stealth ;;
        2)   control_change_speed normal ;;
        3)   control_change_speed aggressive ;;
        '?') control_show_help ;;
        q|Q) control_request_stop ;;
    esac
    return 0
}

# Read and apply every key typed since the last check.
control_poll() {
    ${CONTROL_ACTIVE:-false} || return 0
    [ -s "${CONTROL_KEYS_FILE}" ] || return 0
    local keys="" ch
    keys="$(cat "${CONTROL_KEYS_FILE}" 2>/dev/null)" || keys=""
    : > "${CONTROL_KEYS_FILE}" 2>/dev/null || :
    [ -z "$keys" ] && return 0
    while IFS= read -r -n1 ch; do
        [ -n "$ch" ] && control_handle_key "$ch"
    done <<< "$keys"
    return 0
}

# Block between steps while paused. Keeps the reader running for the caller.
control_wait_if_paused() {
    ${CONTROL_ACTIVE:-false} || return 0
    ${CONTROL_PAUSED} || return 0
    local started_reader=false
    if [ -z "${CONTROL_READER_PID:-}" ]; then
        _control_start_reader
        started_reader=true
    fi
    printf 'Paused. Press c to continue.\n'
    while ${CONTROL_PAUSED}; do
        control_poll
        sleep 1
    done
    ${started_reader} && _control_stop_reader
    return 0
}

control_state_label() {
    if ${CONTROL_STOP_REQUESTED:-false}; then
        printf 'Stopping'
    elif ${CONTROL_PAUSED:-false}; then
        printf 'Paused'
    elif ${CONTROL_ACTIVE:-false}; then
        printf 'Running'
    else
        printf 'Running'
    fi
}
