#!/usr/bin/env bash
# Tests for lib/recover.sh (read-only; no nmap)

_recover_write_events() {
    local dir="$1"
    shift
    printf '%s\n' "$@" > "${dir}/.nmapReconFlow.events"
}

_recover_make_interrupted() {
    local dir="$1"
    mkdir -p "${dir}/nmap"
    _recover_write_events "$dir" \
        '1797209348|2026-12-14T10:00:00Z|run|start|type=Full;profile=normal;version=3.0.0-dev' \
        '1797209350|2026-12-14T10:00:02Z|Port|end|status=done;note=' \
        '1797209360|2026-12-14T10:00:12Z|Script|end|status=error;note=no scripts' \
        '1797209370|2026-12-14T10:00:22Z|Full|start|'
    printf '%s\n' '# 1797209349 2026-12-14T10:00:01Z' 'Port=done' \
        '# 1797209361 2026-12-14T10:00:13Z' 'Script=error' \
        '# 1797209371 2026-12-14T10:00:23Z' 'Full=running' > "${dir}/.nmapReconFlow.state"
    printf '# Nmap done at Mon Jun 15 10:00:15 2026\nPORT STATE SERVICE\n22/tcp open ssh\n' \
        > "${dir}/nmap/Port_10.0.0.1.nmap"
    printf 'PORT STATE SERVICE\n' > "${dir}/nmap/Full_10.0.0.1.nmap"
    : > "${dir}/summary.md"
}

_recover_interrupted_out() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    _recover_make_interrupted "${tmp}/bad"
    recover_one "${tmp}/bad"
)
_recover_bad_text="$(_recover_interrupted_out)"
assert_match 'Recovery report: 10.0.0.1' "$_recover_bad_text" "recover: names the target"
assert_match 'Last saved progress: 2026-12-14T10:00:22Z' "$_recover_bad_text" "recover: shows the last saved time"
assert_match 'Port +Discovery +finished' "$_recover_bad_text" "recover: finished phase is shown"
assert_match 'Script +Service identification +failed' "$_recover_bad_text" "recover: failed phase is shown"
assert_match 'Full +Discovery +started, no finish recorded' "$_recover_bad_text" "recover: interrupted phase is shown"
assert_match 'Partial nmap files: 1' "$_recover_bad_text" "recover: counts partial nmap files"
assert_match 'To continue: nmapReconFlow.sh -H 10.0.0.1 -t Full -o' "$_recover_bad_text" "recover: suggests the resume command"
assert_match 'Original files were not changed' "$_recover_bad_text" "recover: says it is read-only"

_recover_interrupted_rc() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    _recover_make_interrupted "${tmp}/bad"
    recover_one "${tmp}/bad"
)
assert_exit 1 _recover_interrupted_rc

# --- complete work returns 0 ---
_recover_complete_out() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "${tmp}/good/nmap"
    _recover_write_events "${tmp}/good" \
        '1797209348|2026-12-14T10:00:00Z|run|start|type=Port;profile=normal' \
        '1797209350|2026-12-14T10:00:02Z|Port|end|status=done;note=' \
        '1797209351|2026-12-14T10:00:03Z|run|end|state=finished'
    printf 'Port=done\n' > "${tmp}/good/.nmapReconFlow.state"
    printf '# Nmap done at now\n' > "${tmp}/good/nmap/Port_10.0.0.1.nmap"
    recover_one "${tmp}/good"
)
_recover_good_text="$(_recover_complete_out)"
assert_match 'Port +Discovery +finished' "$_recover_good_text" "recover: complete phase is finished"

_recover_good_results_text() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "${tmp}/good/nmap"
    _recover_write_events "${tmp}/good" \
        '1797209348|2026-12-14T10:00:00Z|run|start|type=Port' \
        '1797209350|2026-12-14T10:00:02Z|Port|end|status=done;note=' \
        '1797209351|2026-12-14T10:00:03Z|run|end|state=finished'
    printf 'Port=done\n' > "${tmp}/good/.nmapReconFlow.state"
    printf '# Nmap done at now\n' > "${tmp}/good/nmap/Port_10.0.0.1.nmap"
    case "${1:-}" in
        restarted)
            echo '1797209352|2026-12-14T10:00:04Z|run|start|type=Full' >> "${tmp}/good/.nmapReconFlow.events" ;;
        archived)
            echo truncated > "${tmp}/good/nmap/Port_testhost.nmap.partial.123"
            echo truncated > "${tmp}/good/nmap/Port_testhost.xml.partial.123" ;;
        malformed)
            echo '1797209352|2026-12-14T10:00:04Z|||' >> "${tmp}/good/.nmapReconFlow.events" ;;
    esac
    recover_results "${tmp}"
)
assert_match 'every recorded step finished' "$(_recover_good_results_text)" "recover: complete case wording"

_recover_restart="$(_recover_good_results_text restarted)"
assert_eq 1 "$?" "recover: a prior end cannot complete a new run"
assert_match 'did not record a normal end' "$_recover_restart" "recover: latest interruption is visible"
assert_match ' -t Full ' "$_recover_restart" "recover: latest run supplies the type"

_recover_archived="$(_recover_good_results_text archived)"
assert_eq 1 "$?" "recover: archived partial output needs attention"
assert_match 'Partial nmap files: 2' "$_recover_archived" "recover: archived text and XML are checked"

_recover_malformed="$(_recover_good_results_text malformed 2>&1)"
assert_eq 1 "$?" "recover: malformed event makes completion uncertain"
assert_match 'malformed' "$_recover_malformed" "recover: warns about invalid records"
assert_match 'Last saved progress: 2026-12-14T10:00:03Z' "$_recover_malformed" "recover: retains last valid time"
assert_match 'Port +Discovery +finished' "$_recover_malformed" "recover: keeps valid outcomes"
assert_match 'Result: unfinished or uncertain' "$_recover_malformed" "recover: finishes report despite missing phase"

_recover_complete_rc() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "${tmp}/good/nmap"
    _recover_write_events "${tmp}/good" \
        '1797209348|2026-12-14T10:00:00Z|run|start|type=Port;profile=normal' \
        '1797209350|2026-12-14T10:00:02Z|Port|end|status=done;note=' \
        '1797209351|2026-12-14T10:00:03Z|run|end|state=finished'
    printf 'Port=done\n' > "${tmp}/good/.nmapReconFlow.state"
    printf '# Nmap done at now\n' > "${tmp}/good/nmap/Port_10.0.0.1.nmap"
    recover_results "${tmp}"
)
assert_exit 0 _recover_complete_rc

# --- failed and old records need attention ---
_recover_failed_rc() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "${tmp}/d/nmap"
    _recover_write_events "${tmp}/d" \
        '1797209348|2026-12-14T10:00:00Z|run|start|type=Script' \
        '1797209350|2026-12-14T10:00:02Z|Script|end|status=error;note=nmap exited 1'
    printf 'Script=error\n' > "${tmp}/d/.nmapReconFlow.state"
    recover_one "${tmp}/d"
)
assert_exit 1 _recover_failed_rc

_recover_old_out() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "${tmp}/d/nmap"
    printf 'Port=done\nScript=error\n' > "${tmp}/d/.nmapReconFlow.state"
    printf '# Nmap done at now\n' > "${tmp}/d/nmap/Port_10.0.0.1.nmap"
    recover_one "${tmp}/d"
)
_recover_old_text="$(_recover_old_out)"
assert_match 'Last saved progress: not recorded' "$_recover_old_text" "recover: older record has no time"
assert_match 'This is an older record' "$_recover_old_text" "recover: older record is labelled"
assert_match 'Script +.*failed' "$_recover_old_text" "recover: older status is still read"
assert_match 'Cannot suggest a resume command' "$_recover_old_text" "recover: no type in an older record is stated"

# --- torn event lines are ignored ---
_recover_torn_out() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "${tmp}/d/nmap"
    _recover_write_events "${tmp}/d" \
        'not-a-record' \
        '1797209350|2026-12-14T10:00:02Z|Port|end|status=done;note=' \
        'broken|line'
    printf 'Port=done\n' > "${tmp}/d/.nmapReconFlow.state"
    printf '# Nmap done at now\n' > "${tmp}/d/nmap/Port_10.0.0.1.nmap"
    recover_one "${tmp}/d"
)
assert_match 'Port +Discovery +finished' "$(_recover_torn_out)" "recover: torn event lines do not hide good records"

# --- no records at all ---
_recover_none_rc() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "${tmp}/d/nmap"
    recover_one "${tmp}/d"
)
assert_exit 1 _recover_none_rc

# --- unreadable root returns 2 ---
_recover_missing_rc() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    recover_results "${tmp}/does-not-exist"
)
assert_exit 2 _recover_missing_rc
_recover_empty_rc() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    recover_results "$tmp"
)
assert_exit 2 _recover_empty_rc

# --- a campaign aggregates every target ---
_recover_campaign_out() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "${tmp}/camp/a/nmap" "${tmp}/camp/b/nmap"
    _recover_write_events "${tmp}/camp/a" \
        '1797209348|2026-12-14T10:00:00Z|run|start|type=Port' \
        '1797209350|2026-12-14T10:00:02Z|Port|end|status=done;note=' \
        '1797209351|2026-12-14T10:00:03Z|run|end|state=finished'
    printf 'Port=done\n' > "${tmp}/camp/a/.nmapReconFlow.state"
    printf '# Nmap done at now\n' > "${tmp}/camp/a/nmap/Port_10.0.0.1.nmap"
    _recover_write_events "${tmp}/camp/b" \
        '1797209348|2026-12-14T10:00:00Z|run|start|type=Port' \
        '1797209350|2026-12-14T10:00:02Z|Port|start|'
    printf 'Port=running\n' > "${tmp}/camp/b/.nmapReconFlow.state"
    printf 'PORT STATE\n' > "${tmp}/camp/b/nmap/Port_10.0.0.2.nmap"
    recover_results "${tmp}/camp"
)
_recover_campaign_text="$(_recover_campaign_out)"
assert_match 'Recovery report: 10.0.0.1' "$_recover_campaign_text" "recover: campaign first target"
assert_match 'Recovery report: 10.0.0.2' "$_recover_campaign_text" "recover: campaign second target"
assert_match 'unfinished or uncertain work was found' "$_recover_campaign_text" "recover: campaign summary flags attention"

# --- the check writes nothing ---
_recover_readonly_case() (
    local tmp before after
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    _recover_make_interrupted "${tmp}/bad"
    before="$(find "${tmp}/bad" -type f -exec cksum {} + | LC_ALL=C sort)"
    recover_one "${tmp}/bad" >/dev/null 2>&1
    after="$(find "${tmp}/bad" -type f -exec cksum {} + | LC_ALL=C sort)"
    [ "$before" = "$after" ] && [ ! -e "${tmp}/bad/progress.md" ] && echo unchanged
)
assert_eq "unchanged" "$(_recover_readonly_case)" "recover: no file is written or changed"

# --- resume preview names the steps that run again ---
_recover_resume_preview() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    _recover_make_interrupted "${tmp}/bad"
    resume_preview "${tmp}/bad"
)
_recover_resume_text="$(_recover_resume_preview)"
assert_match 'Earlier progress found. Last saved: 2026-12-14T10:00:22Z' "$_recover_resume_text" "resume: time is shown"
assert_match 'Steps that will run again: Script Full' "$_recover_resume_text" "resume: unfinished steps are named"
assert_match 'did not record a normal end' "$_recover_resume_text" "resume: interrupted run is stated"

_recover_resume_complete() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "${tmp}/good/nmap"
    _recover_write_events "${tmp}/good" \
        '1797209348|2026-12-14T10:00:00Z|run|start|type=Port' \
        '1797209350|2026-12-14T10:00:02Z|Port|end|status=done;note=' \
        '1797209351|2026-12-14T10:00:03Z|run|end|state=finished'
    printf 'Port=done\n' > "${tmp}/good/.nmapReconFlow.state"
    resume_preview "${tmp}/good"
)
assert_match 'none. Finished steps are reused' "$(_recover_resume_complete)" "resume: finished steps are kept"

_recover_resume_fresh() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "${tmp}/fresh"
    resume_preview "${tmp}/fresh"
)
assert_exit 1 _recover_resume_fresh

# --- the resume answer defaults to no ---
_recover_answer_no() ( _resume_answer <<< "n" )
_recover_answer_empty() ( _resume_answer <<< "" )
_recover_answer_yes() ( _resume_answer <<< "yes" )
_recover_answer_y() ( _resume_answer <<< "Y" )
assert_exit 1 _recover_answer_no
assert_exit 1 _recover_answer_empty
assert_exit 0 _recover_answer_yes
assert_exit 0 _recover_answer_y

# --- no TTY means the preview prints and the run continues ---
_recover_confirm_text() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    _recover_make_interrupted "${tmp}/bad"
    RESUME_SCAN=true AUTOPILOT=false resume_confirm "${tmp}/bad" < /dev/null
)
assert_match 'No terminal to confirm. Continuing' "$(_recover_confirm_text)" "resume: piped run continues after the preview"
_recover_confirm_auto() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    _recover_make_interrupted "${tmp}/bad"
    RESUME_SCAN=true AUTOPILOT=true resume_confirm "${tmp}/bad" < /dev/null
)
assert_match 'Autopilot: continuing without a question' "$(_recover_confirm_auto)" "resume: -a continues without a question"

# --- CLI exit codes, with an isolated HOME ---
_recover_cli_rc() (
    local tmp rc
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "${tmp}/home" "${tmp}/good/nmap"
    _recover_write_events "${tmp}/good" \
        '1797209348|2026-12-14T10:00:00Z|run|start|type=Port' \
        '1797209350|2026-12-14T10:00:02Z|Port|end|status=done;note=' \
        '1797209351|2026-12-14T10:00:03Z|run|end|state=finished'
    printf 'Port=done\n' > "${tmp}/good/.nmapReconFlow.state"
    printf '# Nmap done at now\n' > "${tmp}/good/nmap/Port_10.0.0.1.nmap"
    HOME="${tmp}/home" "$BASH" "${SCRIPT_DIR}/nmapReconFlow.sh" --recover "${tmp}/good" >/dev/null 2>&1
    rc=$?
    HOME="${tmp}/home" "$BASH" "${SCRIPT_DIR}/nmapReconFlow.sh" --recover "${tmp}/missing" >/dev/null 2>&1
    printf '%d|%d' "$rc" "$?"
)
assert_eq "0|2" "$(_recover_cli_rc)" "recover: CLI exits 0 for complete and 2 for an unreadable folder"
