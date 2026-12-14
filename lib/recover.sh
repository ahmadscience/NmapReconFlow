#!/usr/bin/env bash
# NmapReconFlow - Read-only crash recovery report
#
#   --recover <DIR>   inspect a target or campaign folder without writing
#
# Exit codes: 0 complete, 1 unfinished or uncertain work, 2 cannot read.

# Latest event per phase, read from .nmapReconFlow.events.
declare -gA REC_EVENT_ISO=()
declare -gA REC_EVENT_EVENT=()
declare -gA REC_EVENT_DETAIL=()
declare -gA REC_EVENT_PHASE=()
REC_LAST_ISO=""
REC_RUN_STARTED=false
REC_RUN_FINISHED=false
REC_RUN_TYPE=""
REC_HAS_EVENTS=false

_recover_known_phases() {
    printf '%s\n' Network Port Script Full Service UDP UDP_Service Vulns Recon
}

_recover_extract_field() {
    local detail="$1" key="$2"
    local rest
    [[ "$detail" == *"${key}="* ]] || return 0
    rest="${detail#*"${key}="}"
    printf '%s' "${rest%%;*}"
}

_recover_read_events() {
    local file="$1" epoch iso phase event detail
    REC_EVENT_ISO=()
    REC_EVENT_EVENT=()
    REC_EVENT_DETAIL=()
    REC_EVENT_PHASE=()
    REC_LAST_ISO=""
    REC_RUN_STARTED=false
    REC_RUN_FINISHED=false
    REC_RUN_TYPE=""
    REC_HAS_EVENTS=true
    [ -f "$file" ] || { REC_HAS_EVENTS=false; return 1; }
    while IFS='|' read -r epoch iso phase event detail; do
        [ -n "$epoch" ] || continue
        [[ "$epoch" =~ ^[0-9]+$ ]] || continue
        [ -n "$iso" ] || continue
        REC_LAST_ISO="$iso"
        if [ "$phase" = "run" ]; then
            case "$event" in
                start)
                    REC_RUN_STARTED=true
                    if [ -z "$REC_RUN_TYPE" ]; then
                        REC_RUN_TYPE="$(_recover_extract_field "$detail" type)"
                    fi ;;
                end) REC_RUN_FINISHED=true ;;
            esac
            continue
        fi
        REC_EVENT_ISO["$phase"]="$iso"
        REC_EVENT_EVENT["$phase"]="$event"
        REC_EVENT_DETAIL["$phase"]="$detail"
        REC_EVENT_PHASE["$phase"]=1
    done < "$file"
    [ -n "$REC_LAST_ISO" ]
}

# Older records have only Phase=status lines and no times.
_recover_read_state() {
    local file="$1" phase status
    REC_EVENT_ISO=()
    REC_EVENT_EVENT=()
    REC_EVENT_DETAIL=()
    REC_EVENT_PHASE=()
    REC_HAS_EVENTS=false
    [ -f "$file" ] || return 1
    while IFS='=' read -r phase status; do
        phase="${phase%$'\r'}"
        status="${status%$'\r'}"
        case "$phase" in ''|\#*) continue ;; esac
        [ "$phase" = "run" ] && continue
        REC_EVENT_EVENT["$phase"]="state"
        REC_EVENT_DETAIL["$phase"]="$status"
        REC_EVENT_PHASE["$phase"]=1
    done < "$file"
    [ "${#REC_EVENT_PHASE[@]}" -gt 0 ]
}

# Describe one recorded phase.
_recover_outcome() {
    local phase="$1"
    local event="${REC_EVENT_EVENT[$phase]:-}"
    local detail="${REC_EVENT_DETAIL[$phase]:-}"
    local note
    note="$(_recover_extract_field "$detail" note)"
    case "$event" in
        state)
            case "$detail" in
                done) printf 'finished' ;;
                error) printf 'failed' ;;
                timeout) printf 'timed out' ;;
                skipped) printf 'skipped' ;;
                running) printf 'started, no finish recorded' ;;
                *) printf 'unknown' ;;
            esac ;;
        end)
            case "$detail" in
                *status=done*) printf 'finished' ;;
                *status=error*) printf 'failed' ;;
                *status=timeout*) printf 'timed out' ;;
                *status=skipped*) printf 'skipped%s' "${note:+ (${note})}" ;;
                *) printf 'outcome not recorded' ;;
            esac ;;
        skip) printf 'skipped%s' "${note:+ (${note})}" ;;
        start) printf 'started, no finish recorded' ;;
        *) printf 'unknown' ;;
    esac
}

_recover_file_state() {
    local file="$1"
    case "$file" in
        *.nmap)
            if grep -q 'Nmap done at' "$file" 2>/dev/null; then printf 'complete'; else printf 'partial or unfinished'; fi ;;
        *.xml)
            if grep -q '</nmaprun>' "$file" 2>/dev/null; then printf 'complete'; else printf 'partial or unfinished'; fi ;;
        *) printf 'saved' ;;
    esac
}

# Print saved files and count partial ones. Sets REC_PARTIAL_COUNT.
_recover_files() {
    local dir="$1" file state shown=0 total=0
    local -a files=()
    REC_PARTIAL_COUNT=0
    while IFS= read -r file; do
        [ -n "$file" ] && files+=("$file")
    done < <(find "${dir}/nmap" -maxdepth 1 -type f 2>/dev/null | LC_ALL=C sort)
    printf 'Saved nmap files:\n'
    if [ "${#files[@]}" -eq 0 ]; then
        printf '  none\n'
    fi
    for file in "${files[@]}"; do
        total=$((total + 1))
        state="$(_recover_file_state "$file")"
        [ "$state" = "partial or unfinished" ] && REC_PARTIAL_COUNT=$((REC_PARTIAL_COUNT + 1))
        shown=$((shown + 1))
        if [ "$shown" -le 12 ]; then
            printf '  %-48s %s\n' "${file#${dir}/}" "$state"
        fi
    done
    if [ "$total" -gt 12 ]; then
        printf '  ... and %d more\n' "$((total - 12))"
    fi
    printf 'Other saved files:'
    local found=false f
    for f in "${dir}/progress.md" "${dir}/summary.md" "${dir}/summary.json" "${dir}/summary.html" \
             "${dir}/.nmapReconFlow.state" "${dir}/.nmapReconFlow.events" "${dir}/campaign_summary.md"; do
        if [ -f "$f" ]; then
            printf ' %s' "${f#${dir}/}"
            found=true
        fi
    done
    if [ -d "${dir}/exports" ]; then
        printf ' exports/'
        found=true
    fi
    if [ -d "${dir}/recon" ]; then
        printf ' recon/'
        found=true
    fi
    ${found} || printf ' none'
    printf '\n'
}

# Inspect one target result folder. Returns 1 when attention is needed.
recover_one() {
    local dir="${1%/}" host type phase stage outcome
    local attention=0 recorded=0
    host="$(detect_result_host "$dir" 2>/dev/null)" || host="$(basename "$dir")"
    type=""
    if _recover_read_events "${dir}/.nmapReconFlow.events"; then
        type="$REC_RUN_TYPE"
    elif _recover_read_state "${dir}/.nmapReconFlow.state"; then
        :
    else
        :
    fi
    if [ -z "$type" ] && [ -f "${dir}/summary.md" ]; then
        type="$(sed -n 's/^scan_type: "\(.*\)"$/\1/p' "${dir}/summary.md" 2>/dev/null | head -n 1)"
    fi

    printf '\nRecovery report: %s\n' "$host"
    printf 'Folder: %s\n' "$dir"
    if [ -n "${REC_LAST_ISO}" ]; then
        printf 'Last saved progress: %s\n' "${REC_LAST_ISO}"
    else
        printf 'Last saved progress: not recorded\n'
    fi
    if ! ${REC_RUN_STARTED} && [ "${#REC_EVENT_PHASE[@]}" -eq 0 ]; then
        printf 'No progress record was found. Saved files can still be useful.\n'
        printf 'The checker cannot show which steps finished or which files are partial.\n'
        attention=1
    else
        printf 'Recorded steps:\n'
        printf '  %-12s %-24s %-34s %s\n' 'STEP' 'STAGE' 'OUTCOME' 'LAST SAVED'
        printf '  %-12s %-24s %-34s %s\n' '----' '-----' '-------' '----------'
        while IFS= read -r phase; do
            [ -n "${REC_EVENT_PHASE[$phase]:-}" ] || continue
            recorded=$((recorded + 1))
            outcome="$(_recover_outcome "$phase")"
            stage="$(phase_stage "$phase")"
            case "$outcome" in
                finished) ;;
                *) attention=1 ;;
            esac
            printf '  %-12s %-24s %-34s %s\n' "$phase" "$stage" "$outcome" "${REC_EVENT_ISO[$phase]:-not recorded}"
        done < <(_recover_known_phases)
        for phase in "${!REC_EVENT_PHASE[@]}"; do
            case "$phase" in
                Network|Port|Script|Full|Service|UDP|UDP_Service|Vulns|Recon) continue ;;
            esac
            recorded=$((recorded + 1))
            outcome="$(_recover_outcome "$phase")"
            [ "$outcome" = "finished" ] || attention=1
            printf '  %-12s %-24s %-34s %s\n' "$phase" "Other" "$outcome" "${REC_EVENT_ISO[$phase]:-not recorded}"
        done
        if ! ${REC_HAS_EVENTS}; then
            printf 'This is an older record: it has outcomes but no saved times.\n'
        fi
        if ! ${REC_RUN_FINISHED} && ${REC_RUN_STARTED}; then
            printf 'The run did not record a normal end. The last step may be unfinished.\n'
            attention=1
        fi
    fi
    _recover_files "$dir"
    if [ "${REC_PARTIAL_COUNT:-0}" -gt 0 ]; then
        printf 'Partial nmap files: %d. They can hold useful text but are not complete.\n' "${REC_PARTIAL_COUNT}"
        attention=1
    fi

    if [ -n "$type" ] && [ -d "${dir}/nmap" ]; then
        printf 'To continue: nmapReconFlow.sh -H %s -t %s -o %s --resume\n' "$host" "$type" "$dir"
        printf 'The resume command asks before it starts when a terminal is available.\n'
    else
        printf 'Cannot suggest a resume command: the scan type is not recorded.\n'
    fi
    printf 'This check only read the folders. Original files were not changed.\n'
    return "$attention"
}

recover_results() {
    local root="${1%/}" dir any=false attention=0
    if [ -z "$root" ] || [ ! -d "$root" ]; then
        log_error "Not a directory: ${root:-<none>}"
        return 2
    fi
    while IFS= read -r dir; do
        any=true
        if ! recover_one "$dir"; then
            attention=1
        fi
    done < <(find_target_dirs "$root")
    if ! ${any}; then
        log_error "No NmapReconFlow results (nmap/ folder) found in ${root}"
        return 2
    fi
    printf '\nThis report cannot restore data that was never written.\n'
    if [ "$attention" -eq 1 ]; then
        printf 'Result: unfinished or uncertain work was found. Keep all original files.\n'
        return 1
    fi
    printf 'Result: every recorded step finished and every nmap file is complete.\n'
    printf 'This does not prove the scan covered every port or that the system is secure.\n'
    return 0
}

# Short summary shown by --resume before any network activity.
resume_preview() {
    local dir="${1%/}" phase outcome
    local unfinished=0
    if _recover_read_events "${dir}/.nmapReconFlow.events"; then
        :
    elif _recover_read_state "${dir}/.nmapReconFlow.state"; then
        :
    else
        return 1
    fi
    printf 'Earlier progress found. Last saved: %s\n' "${REC_LAST_ISO:-not recorded}"
    printf 'Steps that will run again:'
    while IFS= read -r phase; do
        [ -n "${REC_EVENT_PHASE[$phase]:-}" ] || continue
        outcome="$(_recover_outcome "$phase")"
        [ "$outcome" = "finished" ] && continue
        printf ' %s' "$phase"
        unfinished=$((unfinished + 1))
    done < <(_recover_known_phases)
    if [ "$unfinished" -eq 0 ]; then
        printf ' none. Finished steps are reused.'
    fi
    printf '\n'
    printf 'Existing files stay. A step that runs again can replace the files it owns.\n'
    if ! ${REC_RUN_FINISHED} && ${REC_RUN_STARTED}; then
        printf 'The earlier run did not record a normal end.\n'
    fi
    return 0
}

# Read one resume answer. Default is no: new network activity needs a clear yes.
_resume_answer() {
    local answer
    printf 'Continue this run? [y/N] '
    IFS= read -r answer || return 1
    case "${answer:-n}" in
        [Yy]|[Yy][Ee][Ss]) return 0 ;;
        *) return 1 ;;
    esac
}

# Ask before resuming in a single-target interactive run.
resume_confirm() {
    local dir="${1%/}"
    ${RESUME_SCAN:-false} || return 0
    if ! resume_preview "$dir"; then
        printf 'No earlier progress record was found. This run starts fresh.\n'
    fi
    if ${AUTOPILOT:-false}; then
        printf 'Autopilot: continuing without a question.\n'
        return 0
    fi
    if [ -t 0 ]; then
        _resume_answer
        return $?
    fi
    printf 'No terminal to confirm. Continuing because --resume was given.\n'
    return 0
}
