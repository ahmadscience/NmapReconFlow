#!/usr/bin/env bash
# Tests for lib/control.sh (no terminal keys; process pause is real)

# --- availability rules ---
_control_off_live() ( LIVE_CONTROLS=false; IS_TTY=true; control_available )
_control_off_auto() ( AUTOPILOT=true; LIVE_CONTROLS=true; IS_TTY=true; control_available )
_control_off_parallel() ( CONTROL_ALLOWED=false; LIVE_CONTROLS=true; AUTOPILOT=false; IS_TTY=true; control_available )
assert_exit 1 _control_off_live
assert_exit 1 _control_off_auto
assert_exit 1 _control_off_parallel

# --- speed keys change all four nmap knobs and record the change ---
_control_speed_case() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    HOST=h TYPE=Port OUTPUTDIR=. SCAN_PROFILE=normal
    NMAP_TIMING=4 NMAP_MAX_RATE=500 NMAP_MAX_RETRIES=1 NMAP_MAX_SCAN_DELAY=20
    init_phases Port
    CONTROL_ACTIVE=true CONTROL_KEYS_FILE=.keys CONTROL_RUN_FILE=.run
    : > .keys; printf 'running\n' > .run
    control_handle_key 3 >/dev/null
    printf 'fast=%s:%s:%s:%s:%s\n' "$SCAN_PROFILE" "$NMAP_TIMING" "$NMAP_MAX_RATE" "$NMAP_MAX_RETRIES" "$NMAP_MAX_SCAN_DELAY"
    control_handle_key 2 >/dev/null
    printf 'normal=%s:%s:%s\n' "$SCAN_PROFILE" "$NMAP_TIMING" "$NMAP_MAX_RATE"
    control_handle_key 1 >/dev/null
    printf 'slow=%s:%s:%s\n' "$SCAN_PROFILE" "$NMAP_TIMING" "$NMAP_MAX_RATE"
    printf 'event=%s\n' "$(grep -c '|run|speed|' .nmapReconFlow.events)"
)
_control_speed_text="$(_control_speed_case)"
assert_match 'fast=aggressive:5:5000:1:5' "$_control_speed_text" "control: 3 selects aggressive"
assert_match 'normal=normal:4:500' "$_control_speed_text" "control: 2 selects normal"
assert_match 'slow=stealth:2:100' "$_control_speed_text" "control: 1 selects stealth"
assert_match 'event=3' "$_control_speed_text" "control: every speed change is recorded"

# --- help text explains the keys and the speed cost ---
_control_help() (
    printf 'normal' >/dev/null
    control_show_help 2>&1
)
_control_help_text="$(_control_help)"
assert_match 'p  pause' "$_control_help_text" "control: help names pause"
assert_match 'about 100 packets/s' "$_control_help_text" "control: help explains stealth load"
assert_match 'about 5000 packets/s' "$_control_help_text" "control: help explains aggressive load"
assert_match 'next scan step' "$_control_help_text" "control: help explains when speed applies"

# --- pause and resume a real process group ---
_control_pause_case() (
    local tmp pid pgid state1 state2 i
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    HOST=h TYPE=Port OUTPUTDIR=. SCAN_PROFILE=normal NMAP_MAX_RATE=500
    init_phases Port
    CONTROL_ACTIVE=true CONTROL_KEYS_FILE=.keys CONTROL_RUN_FILE=.run
    : > .keys; printf 'running\n' > .run
    _spawn_group sleep 30
    pid="${SPAWNED_PID}"
    CONTROL_PIDS["$pid"]=1
    for i in $(seq 1 30); do
        pgid="$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d ' ')"
        [ "$pgid" = "$pid" ] && break
        sleep 0.1
    done
    control_pause >/dev/null 2>&1
    state1="$(ps -o stat= -p "$pid" 2>/dev/null | tr -d ' ')"
    control_resume >/dev/null 2>&1
    state2="$(ps -o stat= -p "$pid" 2>/dev/null | tr -d ' ')"
    _kill_tree "$pid" TERM
    wait "$pid" 2>/dev/null
    printf '%s|%s' "${state1:0:1}" "${state2:0:1}"
)
_control_pause_text="$(_control_pause_case)"
assert_match '^T' "${_control_pause_text%%|*}" "control: pause stops the scan process"
assert_match '^[^T]' "${_control_pause_text##*|}" "control: continue resumes the scan process"

# --- paused time is removed from elapsed time ---
_control_elapsed() (
    local start
    start=$(( $(date +%s) - 5 ))
    CONTROL_PAUSE_TOTAL=2
    CONTROL_PAUSED=false
    control_elapsed_active "$start"
)
assert_match '^[34]$' "$(_control_elapsed)" "control: paused seconds do not count toward the timeout"

# --- keys are consumed once ---
_control_keys_case() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    HOST=h TYPE=Port OUTPUTDIR=. SCAN_PROFILE=normal
    init_phases Port
    CONTROL_ACTIVE=true CONTROL_KEYS_FILE=.keys CONTROL_RUN_FILE=.run
    : > .keys; printf 'running\n' > .run
    printf 'p' > .keys
    control_poll >/dev/null 2>&1
    printf 'paused=%s ' "$CONTROL_PAUSED"
    printf 'c' > .keys
    control_poll >/dev/null 2>&1
    printf 'resumed=%s keys=%s' "$CONTROL_PAUSED" "$(wc -c < .keys | tr -d ' ')"
)
assert_eq "paused=true resumed=false keys=0" "$(_control_keys_case)" \
    "control: p pauses, c resumes, keys are cleared"

# --- q stops with status 130 ---
_control_stop_case() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    CONTROL_ACTIVE=true CONTROL_KEYS_FILE=.keys CONTROL_RUN_FILE=.run
    : > .keys; printf 'running\n' > .run
    cleanup_and_exit() { exit "$1"; }
    control_request_stop >/dev/null 2>&1
    echo not-stopped
)
assert_exit 130 _control_stop_case

# --- shutdown removes the private control files ---
_control_shutdown_case() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    printf x > .keys; printf x > .run
    CONTROL_ACTIVE=true CONTROL_KEYS_FILE=.keys CONTROL_RUN_FILE=.run
    control_shutdown
    [ ! -e .keys ] && [ ! -e .run ] && echo removed
)
assert_eq "removed" "$(_control_shutdown_case)" "control: shutdown removes keys and state files"
