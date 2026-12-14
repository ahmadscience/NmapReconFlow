#!/usr/bin/env bash
# NmapReconFlow - Incremental progress records
#
# Three files live beside the scan output:
#   .nmapReconFlow.state    append-only "Phase=status" records (compatible)
#   .nmapReconFlow.events   append-only "epoch|iso|phase|event|detail" log
#   progress.md             human-readable snapshot, replaced atomically
#
# A snapshot never replaces summary.md and never deletes scan output.

PROGRESS_STATE_FILE=".nmapReconFlow.state"
PROGRESS_EVENTS_FILE=".nmapReconFlow.events"
PROGRESS_MD="progress.md"
PROGRESS_LAST_EPOCH=""
PROGRESS_LAST_ISO=""
PROGRESS_RUN_STATE="running"

progress_now_iso() {
    date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S'
}

progress_now_clock() {
    date '+%H:%M:%S'
}

# One sanitized line in the event log.
#   $1 phase (use "run" for controls and run-level events)
#   $2 event (start, end, skip, pause, resume, speed, stop, note)
#   $3 detail (any short text; '|' and newlines become spaces)
progress_event() {
    local phase="${1:--}" event="$2" detail="${3:-}"
    local epoch iso
    detail="${detail//|/ }"
    detail="${detail//$'\n'/ }"
    detail="${detail//$'\t'/ }"
    epoch="$(date +%s)"
    iso="$(progress_now_iso)"
    printf '%s|%s|%s|%s|%s\n' "$epoch" "$iso" "$phase" "$event" "$detail" \
        >> "${PROGRESS_EVENTS_FILE}" 2>/dev/null || true
    # Keep control changes in the state file as comments. Old readers skip
    # them; the phase=status lines stay unchanged.
    if [ "$phase" = "run" ]; then
        case "$event" in
            pause|resume|speed|stop)
                printf '# %s %s control=%s%s\n' "$epoch" "$iso" "$event" "${detail:+ $detail}" \
                    >> "${PROGRESS_STATE_FILE}" 2>/dev/null || true ;;
        esac
    fi
    PROGRESS_LAST_EPOCH="$epoch"
    PROGRESS_LAST_ISO="$iso"
}

# Append a phase status with a timestamp comment. Readers that only know the
# old "Phase=status" format ignore comment lines.
#   $1 phase   $2 status (running, done, error, timeout, skipped)
progress_write_state() {
    local phase="$1" status="$2"
    {
        printf '# %s %s\n' "$(date +%s)" "$(progress_now_iso)"
        printf '%s=%s\n' "$phase" "$status"
    } >> "${PROGRESS_STATE_FILE}" 2>/dev/null || true
}

progress_init_run() {
    PROGRESS_RUN_STATE="running"
    progress_event run start "type=${TYPE:-unknown};profile=${SCAN_PROFILE:-normal};version=${NMAPRF_VERSION:-unknown}"
    progress_snapshot running
}

progress_finish_run() {
    PROGRESS_RUN_STATE="finished"
    progress_event run end "state=finished"
    progress_snapshot finished
}

progress_phase_started() {
    local phase="$1"
    PROGRESS_RUN_STATE="running"
    progress_event "$phase" start ""
    progress_write_state "$phase" running
    progress_snapshot running
}

progress_phase_finished() {
    local phase="$1" status="$2" note="${3:-}"
    progress_event "$phase" end "status=${status};note=${note}"
    progress_snapshot running
}

progress_phase_skipped() {
    local phase="$1" note="${2:-}"
    progress_event "$phase" skip "note=${note}"
    progress_snapshot running
}

progress_control_note() {
    local event="$1" detail="${2:-}"
    case "$event" in
        pause)  PROGRESS_RUN_STATE="paused" ;;
        resume) PROGRESS_RUN_STATE="running" ;;
        stop)   PROGRESS_RUN_STATE="stopped" ;;
    esac
    progress_event run "$event" "$detail"
    progress_snapshot "${PROGRESS_RUN_STATE:-running}"
}

# ISO time of the most recent saved event, or empty when none exists.
progress_last_saved() {
    local line
    if [ -n "${PROGRESS_LAST_ISO}" ]; then
        printf '%s' "${PROGRESS_LAST_ISO}"
        return 0
    fi
    if [ -s "${PROGRESS_EVENTS_FILE}" ]; then
        line="$(tail -n 1 "${PROGRESS_EVENTS_FILE}" 2>/dev/null)"
        [ -n "$line" ] && printf '%s' "$(printf '%s' "$line" | cut -d'|' -f2)"
    fi
}

# Human status for a phase. Uses the live arrays when present.
_progress_phase_label() {
    local phase="$1" state="$2"
    local status="${PHASE_STATUS[$phase]:-pending}"
    local note="${PHASE_NOTE[$phase]:-}"
    case "$status" in
        done)    printf 'Finished' ;;
        error)   printf 'Failed' ;;
        timeout) printf 'Timed out' ;;
        skipped) printf 'Skipped%s' "${note:+ (${note})}" ;;
        running)
            if [ "$state" = "stopped" ]; then
                printf 'Started, no finish recorded'
            else
                printf 'Running'
            fi ;;
        *) printf 'Not started' ;;
    esac
}

# Complete, partial or saved. nmap writes "Nmap done at" only when a scan ends.
_progress_file_state() {
    local file="$1"
    case "$file" in
        *.nmap|*.nmap.partial.*)
            if grep -q 'Nmap done at' "$file" 2>/dev/null; then
                printf 'complete'
            else
                printf 'partial or unfinished'
            fi ;;
        *.xml|*.xml.partial.*)
            if grep -q '</nmaprun>' "$file" 2>/dev/null; then
                printf 'complete'
            else
                printf 'partial or unfinished'
            fi ;;
        *) printf 'saved' ;;
    esac
}

# Write progress.md from the current state. Safe to call at any time.
#   $1 = run state: running, paused, stopped or finished
progress_snapshot() {
    local state="${1:-${PROGRESS_RUN_STATE:-running}}"
    local tmp="${PROGRESS_MD}.tmp.$$"
    local iso phase stage last_stage="" count=0 more=0 file size fstate
    local _epoch _iso _phase _event _detail _shown=0
    local -a files=()

    iso="$(progress_now_iso)"
    if ! {
        printf '# Progress record\n\n'
        printf 'Target: %s\n' "${HOST:-unknown}"
        printf 'Scan type: %s\n' "${TYPE:-unknown}"
        printf 'Speed: %s\n' "${SCAN_PROFILE:-normal}"
        printf 'State: %s\n' "$state"
        printf 'Last saved: %s\n\n' "$iso"
        printf 'This file is written while the run is in progress. The summary.md file is only replaced when a run finishes.\n'
        printf 'A saved file can contain output from an earlier run. Check its state below.\n\n'

        printf '## Steps\n\n'
        if [ "${#SCAN_PHASES[@]}" -eq 0 ]; then
            printf 'No step list is available. Completion is unknown.\n\n'
        else
            for phase in "${SCAN_PHASES[@]}"; do
                if declare -F phase_stage >/dev/null 2>&1; then
                    stage="$(phase_stage "$phase")"
                else
                    stage="Other"
                fi
                if [ "$stage" != "$last_stage" ]; then
                    printf '### %s\n\n' "$stage"
                    last_stage="$stage"
                fi
                printf -- '- %s: %s\n' "$phase" "$(_progress_phase_label "$phase" "$state")"
            done
            printf '\n'
        fi

        printf '## Control changes\n\n'
        while IFS='|' read -r _epoch _iso _phase _event _detail; do
            [ "$_phase" = "run" ] || continue
            case "$_event" in pause|resume|speed|stop) ;; *) continue ;; esac
            printf -- '- %s: %s%s\n' "$_iso" "$_event" "${_detail:+ (${_detail})}"
            _shown=$((_shown + 1))
        done < <(grep -E '^[0-9]+\|[^|]*\|run\|(pause|resume|speed|stop)\|' \
                 "${PROGRESS_EVENTS_FILE}" 2>/dev/null | tail -n 20)
        [ "$_shown" -eq 0 ] && printf 'None yet.\n'
        printf '\n'

        printf '## Saved files\n\n'
        printf 'Path | Bytes | State\n'
        printf -- '--- | --- | ---\n'
        files=()
        while IFS= read -r file; do
            [ -n "$file" ] && files+=("$file")
        done < <(find nmap recon exports -maxdepth 2 -type f 2>/dev/null | LC_ALL=C sort)
        for file in "${PROGRESS_MD}" "${PROGRESS_STATE_FILE}" "${PROGRESS_EVENTS_FILE}" \
                    summary.md summary.json summary.html campaign_summary.md; do
            [ -f "$file" ] && files+=("$file")
        done
        if [ "${#files[@]}" -eq 0 ]; then
            files+=("")
        fi
        for file in "${files[@]}"; do
            [ -n "$file" ] || continue
            case "$file" in
                *'.tmp.'*|*'.partial'|"${PROGRESS_MD}") continue ;;
            esac
            count=$((count + 1))
            if [ "$count" -gt 200 ]; then
                more=$((more + 1))
                continue
            fi
            size="$(wc -c < "$file" 2>/dev/null | tr -d ' ')"
            fstate="$(_progress_file_state "$file")"
            printf '%s | %s | %s\n' "$file" "${size:-0}" "$fstate"
        done
        if [ "$more" -gt 0 ]; then
            printf '\n... and %d more file(s).\n' "$more"
        fi
        if [ "$count" -eq 0 ]; then
            printf 'No files were saved yet.\n'
        fi
        printf '\n'
        printf 'Unfinished files can hold partial information. Keep them. Do not run the same step into a folder you did not intend to reuse.\n'
    } > "${tmp}" 2>/dev/null; then
        rm -f "${tmp}" 2>/dev/null
        log_warning "Could not save ${PROGRESS_MD}. Check folder permissions and free space."
        return 1
    fi
    if ! mv -f "${tmp}" "${PROGRESS_MD}" 2>/dev/null; then
        rm -f "${tmp}" 2>/dev/null
        log_warning "Could not replace ${PROGRESS_MD}. The previous file was kept."
        return 1
    fi
    return 0
}

# Keep an incomplete nmap file instead of deleting it before a rescan.
#   $1 = the .nmap path used by the next scan
# Returns 0 when the path is free, 1 when the old file could not be moved.
_keep_partial_nmap_output() {
    local output_file="$1"
    local stamp base kept
    [ -f "$output_file" ] || return 0
    grep -q 'Nmap done at' "$output_file" 2>/dev/null && return 0

    stamp="$(date +%Y%m%d_%H%M%S)"
    base="${output_file%.nmap}"
    kept="${output_file}.partial.${stamp}"
    if [ -e "$kept" ]; then
        kept="${kept}.$$"
    fi
    if ! mv -f "$output_file" "$kept" 2>/dev/null; then
        log_warning "Cannot keep the incomplete file ${output_file}. Not starting a scan over it."
        return 1
    fi
    log_warning "Kept incomplete output as ${kept}"
    progress_event run note "kept incomplete output ${kept}"
    if [ -f "${base}.xml" ]; then
        mv -f "${base}.xml" "${base}.xml.partial.${stamp}" 2>/dev/null || true
    fi
    if [ -f "${base}.gnmap" ]; then
        mv -f "${base}.gnmap" "${base}.gnmap.partial.${stamp}" 2>/dev/null || true
    fi
    return 0
}

# Print speed changes as YAML list items (indented by $1 spaces).
progress_speed_yaml() {
    local indent="${1:-  }" epoch iso phase event detail from to
    [ -s "${PROGRESS_EVENTS_FILE}" ] || return 0
    while IFS='|' read -r epoch iso phase event detail; do
        [ "$phase" = "run" ] && [ "$event" = "speed" ] || continue
        from="${detail#*from=}"
        from="${from%%;*}"
        to="${detail#*to=}"
        to="${to%%;*}"
        printf '%s- time: "%s"\n' "$indent" "$iso"
        printf '%s  from: "%s"\n' "$indent" "$from"
        printf '%s  to: "%s"\n' "$indent" "$to"
    done < "${PROGRESS_EVENTS_FILE}"
}

# Print speed changes as Markdown table rows. Return 0 when a row was printed.
progress_speed_markdown() {
    local epoch iso phase event detail from to printed=1
    [ -s "${PROGRESS_EVENTS_FILE}" ] || return 1
    while IFS='|' read -r epoch iso phase event detail; do
        [ "$phase" = "run" ] && [ "$event" = "speed" ] || continue
        from="${detail#*from=}"
        from="${from%%;*}"
        to="${detail#*to=}"
        to="${to%%;*}"
        printf '| %s | %s | %s |\n' "$iso" "$from" "$to"
        printed=0
    done < "${PROGRESS_EVENTS_FILE}"
    return "$printed"
}

# True when any speed change was recorded.
progress_has_speed_changes() {
    [ -s "${PROGRESS_EVENTS_FILE}" ] || return 1
    grep -qE '^[0-9]+\|[^|]*\|run\|speed\|' "${PROGRESS_EVENTS_FILE}" 2>/dev/null
}
