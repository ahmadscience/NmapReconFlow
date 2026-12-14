#!/usr/bin/env bash
# Tests for lib/progress.sh (no network, no nmap)

_progress_full_case() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    HOST=10.0.0.1 TYPE=Port SCAN_PROFILE=normal NMAP_MAX_RATE=500 OUTPUTDIR=.
    init_phases Port
    printf 'old report\n' > summary.md
    progress_init_run >/dev/null 2>&1
    progress_phase_started Port >/dev/null 2>&1
    progress_write_state Port done
    progress_phase_finished Port done "" >/dev/null 2>&1
    progress_finish_run >/dev/null 2>&1
    printf 'events=%s\n' "$(grep -c '|Port|' .nmapReconFlow.events)"
    printf 'running=%s\n' "$(grep -c '^Port=running$' .nmapReconFlow.state)"
    printf 'done=%s\n' "$(grep -c '^Port=done$' .nmapReconFlow.state)"
    printf 'comments=%s\n' "$(grep -c '^# ' .nmapReconFlow.state)"
    printf 'state=%s\n' "$(grep -c '^State: finished$' progress.md)"
    printf 'summary=%s\n' "$(cat summary.md)"
    printf 'saved=%s\n' "$(progress_last_saved | grep -cE '^20[0-9]{2}-')"
)
_progress_text="$(_progress_full_case)"
assert_match 'events=2' "$_progress_text" "progress: phase start and end are recorded"
assert_match 'running=1' "$_progress_text" "progress: phase start is saved immediately"
assert_match 'done=1' "$_progress_text" "progress: phase finish is saved"
assert_match 'comments=2' "$_progress_text" "progress: state lines carry timestamps"
assert_match 'state=1' "$_progress_text" "progress: snapshot shows the finished run"
assert_match 'summary=old report' "$_progress_text" "progress: snapshot never replaces summary.md"
assert_match 'saved=1' "$_progress_text" "progress: last saved time is available"

# --- save_phase_state (ui.sh) writes the new format ---
_progress_save_case() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    save_phase_state Port done
    grep -q '^Port=done$' .nmapReconFlow.state && grep -q '^# ' .nmapReconFlow.state
)
assert_exit 0 _progress_save_case

# --- load_phase_state skips comments and keeps the latest status ---
_progress_load_case() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    printf '%s\n' '# 1 2026-12-14T10:00:00Z' 'Port=running' \
        '# 2 2026-12-14T10:00:02Z' 'Port=done' 'Script=error' \
        '# junk' 'Not A Phase=done' > .nmapReconFlow.state
    load_phase_state
    printf '%s|%s|%s' "${COMPLETED_PHASES[Port]:-}" "${COMPLETED_PHASES[Script]:-}" \
        "${#COMPLETED_PHASES[@]}"
)
assert_eq "done|error|2" "$(_progress_load_case)" "load_phase_state: comments and junk are ignored"

# --- incomplete nmap output is kept, not deleted ---
_progress_partial_case() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    mkdir nmap
    printf 'PORT STATE\n' > nmap/Port_h.nmap
    printf '<nmaprun>' > nmap/Port_h.xml
    printf 'data' > nmap/Port_h.gnmap
    _keep_partial_nmap_output nmap/Port_h.nmap >/dev/null 2>&1
    printf 'partials=%s|orig=%s' \
        "$(find nmap -name '*.partial.*' | wc -l | tr -d ' ')" \
        "$([ -e nmap/Port_h.nmap ] && echo yes || echo no)"
)
assert_eq "partials=3|orig=no" "$(_progress_partial_case)" "progress: partial nmap files are preserved"

_progress_complete_case() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    mkdir nmap
    printf '# Nmap done at now\n' > nmap/Script_h.nmap
    _keep_partial_nmap_output nmap/Script_h.nmap >/dev/null 2>&1
    [ -e nmap/Script_h.nmap ] && [ -z "$(find nmap -name '*.partial.*')" ] && echo kept
)
assert_eq "kept" "$(_progress_complete_case)" "progress: complete nmap files are not renamed"

# --- speed changes are readable in YAML and Markdown ---
_progress_speed_case() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    progress_event run speed "from=normal;to=aggressive;timing=5;rate=5000"
    progress_speed_yaml "  "
    printf 'markdown:\n'
    progress_speed_markdown
    progress_has_speed_changes && printf 'found=yes\n'
)
_progress_speed_text="$(_progress_speed_case)"
assert_match 'from: "normal"' "$_progress_speed_text" "progress: speed YAML keeps the old value"
assert_match 'to: "aggressive"' "$_progress_speed_text" "progress: speed YAML keeps the new value"
assert_match 'normal [|] aggressive' "$_progress_speed_text" "progress: speed Markdown row"
assert_match 'found=yes' "$_progress_speed_text" "progress: speed change is detected"

# --- no speed changes, no false positive ---
_progress_no_speed() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    progress_event run start "type=Port"
    if progress_has_speed_changes; then echo found; else echo none; fi
)
assert_eq "none" "$(_progress_no_speed)" "progress: start event is not a speed change"

# --- pause/resume/speed/stop are visible in the state and progress.md ---
_progress_controls_case() (
    local tmp pause_state resume_state stop_state
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    HOST=h TYPE=Script SCAN_PROFILE=stealth NMAP_MAX_RATE=100 OUTPUTDIR=.
    init_phases Script
    progress_init_run >/dev/null 2>&1
    progress_phase_started Port >/dev/null 2>&1
    progress_control_note pause "at=10:00:00" >/dev/null 2>&1
    pause_state="$(grep '^State:' progress.md)"
    progress_control_note resume "paused_seconds=2" >/dev/null 2>&1
    resume_state="$(grep '^State:' progress.md)"
    progress_event run speed "from=stealth;to=aggressive;timing=5;rate=5000"
    progress_snapshot running >/dev/null 2>&1
    progress_control_note stop "requested" >/dev/null 2>&1
    stop_state="$(grep '^State:' progress.md)"
    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s' "$pause_state" "$resume_state" "$stop_state" \
        "$(grep -c 'control=pause' .nmapReconFlow.state)" \
        "$(grep -c 'control=resume' .nmapReconFlow.state)" \
        "$(grep -c 'control=speed' .nmapReconFlow.state)" \
        "$(grep -c 'control=stop' .nmapReconFlow.state)" \
        "$(grep -c '^Port=running$' .nmapReconFlow.state)" \
        "$(grep -cE '^- .*: (pause|resume|speed|stop)' progress.md)"
)
assert_eq "State: paused|State: running|State: stopped|1|1|1|1|1|4" \
    "$(_progress_controls_case)" \
    "progress: pause, resume, speed and stop are saved in state and progress.md"
