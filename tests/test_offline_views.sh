#!/usr/bin/env bash
# Synthetic text and display inputs only. No terminal or external processes under control.

_offline_text="$(printf 'alpha, beta\tthird # comment\r\n\nlast' | split_target_entries)"
assert_eq $'alpha\nbeta\nthird\nlast' "$_offline_text" 'list text: mixed delimiters, comments and unterminated last line'

_offline_preview() (
    TL_INPUT_COUNT=5
    TL_ACCEPTED=(one.invalid two.invalid)
    TL_TARGETS=("${TL_ACCEPTED[@]}")
    local -A TL_KIND_COUNT=([hostname]=2)
    TL_RANGES=()
    TL_REJECTED=('?|invalid entry')
    TL_DUPLICATES=(one.invalid)
    TL_EXCLUDED=(three.invalid)
    print_target_preview fixture false
)
_offline_list="$(_offline_preview)"
assert_match 'Entries read: 5' "$_offline_list" 'preview: shows total input count'
assert_match 'Accepted: 2 .*2 names' "$_offline_list" 'preview: shows accepted names'
assert_match 'Rejected: 1 +Duplicates removed: 1 +Excluded by you: 1' "$_offline_list" 'preview: separates skipped categories'
assert_match '[?]: invalid entry' "$_offline_list" 'preview: includes rejection reason'

# Present fixture states in reverse order to check the dashboard grouping independently.
_offline_dashboard() (
    disable_colors
    IS_TTY=true HOST=example.invalid CONTROL_STOP_REQUESTED=false
    CONTROL_PAUSED="$1" SCAN_PROFILE="$2" NMAP_MAX_RATE="$3"
    SCAN_PHASES=(Service Full)
    PHASE_START=() PHASE_NOTE=()
    PHASE_STATUS=([Full]=done [Service]=pending)
    render_dashboard 2>&1
)
_offline_paused="$(_offline_dashboard true first 10)"
_offline_running="$(_offline_dashboard false second 20)"
assert_match 'Discovery.*Full.*Service identification.*Service' "$_offline_paused" 'dashboard: discovery is displayed first'
assert_match 'Progress: 1/2 steps finished' "$_offline_paused" 'dashboard: pending work remains incomplete'
assert_match 'State: Paused .*Speed: first [(]10 packets/s[)]' "$_offline_paused" 'dashboard: paused fixture shows original speed'
assert_match 'State: Running .*Speed: second [(]20 packets/s[)]' "$_offline_running" 'dashboard: resumed fixture shows changed speed'
