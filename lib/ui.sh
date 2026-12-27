#!/usr/bin/env bash
# NmapReconFlow - UI: colors, progress bar, dashboard

IS_TTY=false
[ -t 1 ] && IS_TTY=true

# ANSI colors only on a terminal. Piped output, cron/CI logs and NO_COLOR
# (https://no-color.org) get plain text. FORCE_COLOR=1 overrides.
enable_colors() {
    RED='\033[0;31m'
    YELLOW='\033[0;33m'
    GREEN='\033[0;32m'
    BLUE='\033[0;34m'
    BOLD='\033[1m'
    NC='\033[0m'
}
disable_colors() {
    RED='' YELLOW='' GREEN='' BLUE='' BOLD='' NC=''
}
if [ -n "${FORCE_COLOR:-}" ]; then
    enable_colors
elif [ -n "${NO_COLOR:-}" ] || ! ${IS_TTY}; then
    disable_colors
else
    enable_colors
fi

declare -a SCAN_PHASES=()
declare -A PHASE_STATUS=()
declare -A PHASE_START=()
declare -A PHASE_END=()
declare -A PHASE_NOTE=()

init_phases() {
    local type="$1"
    SCAN_PHASES=()
    case "$type" in
        [Nn]etwork) SCAN_PHASES=("Network") ;;
        [Pp]ort)    SCAN_PHASES=("Port") ;;
        [Ss]cript)  SCAN_PHASES=("Port" "Script") ;;
        [Ff]ull)    SCAN_PHASES=("Full" "Service") ;;
        [Uu][Dd][Pp]) SCAN_PHASES=("UDP" "UDP_Service") ;;
        [Vv]ulns)   SCAN_PHASES=("Port" "Vulns") ;;
        [Rr]econ)   SCAN_PHASES=("Port" "Script" "Recon") ;;
        [Aa]ll)     SCAN_PHASES=("Port" "Script" "Full" "Service" "UDP" "UDP_Service" "Vulns" "Recon") ;;
    esac
    for phase in "${SCAN_PHASES[@]}"; do
        PHASE_STATUS["$phase"]="pending"
    done
}

# Which part of the workflow a step belongs to. Discovery asks which ports
# answer. Service identification asks what software uses a confirmed open port.
phase_stage() {
    case "$1" in
        Network|Port|Full|UDP)          printf 'Discovery' ;;
        Script|Service|UDP_Service)     printf 'Service identification' ;;
        Vulns|Recon)                    printf 'Review' ;;
        *)                              printf 'Other' ;;
    esac
}

# Short plain-language description of a step, for reports.
phase_description() {
    case "$1" in
        Network)     printf 'Live hosts in the network' ;;
        Port)        printf 'Common TCP ports' ;;
        Script)      printf 'Service details for confirmed ports' ;;
        Full)        printf 'Wider TCP port discovery' ;;
        Service)     printf 'Service details for newly found ports' ;;
        UDP)         printf 'UDP port discovery' ;;
        UDP_Service) printf 'Service details for confirmed UDP ports' ;;
        Vulns)       printf 'Vulnerability references to review' ;;
        Recon)       printf 'Follow-up suggestions, review only' ;;
        *)           printf 'Additional step' ;;
    esac
}

start_phase() {
    local phase="$1"
    if declare -F control_wait_if_paused >/dev/null 2>&1; then
        control_wait_if_paused
    fi
    PHASE_STATUS["$phase"]="running"
    PHASE_START["$phase"]="$(date +%s)"
    if declare -F progress_phase_started >/dev/null 2>&1; then
        progress_phase_started "$phase"
    fi
    render_dashboard
}

end_phase() {
    local phase="$1"
    local rc="${2:-0}"
    PHASE_END["$phase"]="$(date +%s)"
    if [ "$rc" -eq 124 ]; then
        PHASE_STATUS["$phase"]="timeout"
    elif [ "$rc" -eq 125 ]; then
        # Phase chose not to run (e.g. UDP without root/sudo in autopilot)
        PHASE_STATUS["$phase"]="skipped"
        [ -z "${PHASE_NOTE[$phase]:-}" ] && PHASE_NOTE["$phase"]="not runnable"
    elif [ "$rc" -ne 0 ]; then
        PHASE_STATUS["$phase"]="error"
    else
        PHASE_STATUS["$phase"]="done"
    fi
    save_phase_state "$phase" "${PHASE_STATUS[$phase]}"
    if declare -F progress_phase_finished >/dev/null 2>&1; then
        progress_phase_finished "$phase" "${PHASE_STATUS[$phase]}" "${PHASE_NOTE[$phase]:-}"
    fi
    render_dashboard
}

skip_phase() {
    local phase="$1"
    local reason="${2:-}"
    PHASE_STATUS["$phase"]="skipped"
    PHASE_NOTE["$phase"]="$reason"
    if declare -F progress_phase_skipped >/dev/null 2>&1; then
        progress_phase_skipped "$phase" "$reason"
    fi
    render_dashboard
}

# Print the steps of this run that failed or timed out, separated by spaces.
failed_phases() {
    local phase failed=""
    for phase in "${SCAN_PHASES[@]}"; do
        case "${PHASE_STATUS[$phase]:-}" in
            error|timeout) failed="${failed:+${failed} }${phase}" ;;
        esac
    done
    printf '%s' "${failed}"
}

save_phase_state() {
    local phase="$1"
    local status="$2"
    if declare -F progress_write_state >/dev/null 2>&1; then
        progress_write_state "$phase" "$status"
    else
        echo "${phase}=${status}" >> ".nmapReconFlow.state"
    fi
}

# Read the latest status per phase. Comment lines and unknown values are
# ignored, so an interrupted write cannot mark work as finished.
load_phase_state() {
    declare -gA COMPLETED_PHASES=()
    [ -f ".nmapReconFlow.state" ] || return 0
    while IFS='=' read -r phase status; do
        phase="${phase%$'\r'}"
        status="${status%$'\r'}"
        case "$phase" in ''|'#'*) continue ;; esac
        [[ "$phase" =~ ^[A-Za-z_]+$ ]] || continue
        [[ "$status" =~ ^(done|error|timeout|skipped|running)$ ]] || continue
        COMPLETED_PHASES["$phase"]="$status"
    done < ".nmapReconFlow.state"
}

is_phase_completed() {
    local phase="$1"
    [ "${COMPLETED_PHASES[$phase]:-}" = "done" ]
}

format_duration() {
    local secs="$1"
    printf '%02d:%02d' $((secs / 60)) $((secs % 60))
}

render_dashboard() {
    $IS_TTY || return 0

    local total=${#SCAN_PHASES[@]}
    [ "$total" -eq 0 ] && return 0

    local done_count=0 stage phase status icon color elapsed note end_time secs
    local stage_has state_label="Running"
    if declare -F control_state_label >/dev/null 2>&1; then
        state_label="$(control_state_label)"
    fi

    printf '%b' "${BOLD}=== NmapReconFlow Dashboard === Target: ${HOST} ===${NC}\n" >&2
    printf ' State: %s · Speed: %s (%s packets/s)\n' "$state_label" "${SCAN_PROFILE:-normal}" "${NMAP_MAX_RATE:-?}" >&2

    for stage in "Discovery" "Service identification" "Review" "Other"; do
        stage_has=false
        for phase in "${SCAN_PHASES[@]}"; do
            [ "$(phase_stage "$phase")" = "$stage" ] && stage_has=true
        done
        ${stage_has} || continue
        printf '%b %s%b\n' "${BOLD}" "$stage" "${NC}" >&2
        for phase in "${SCAN_PHASES[@]}"; do
            [ "$(phase_stage "$phase")" = "$stage" ] || continue
            status="${PHASE_STATUS[$phase]:-pending}"
            icon="[ ]"; color="${NC}"
            case "$status" in
                pending) icon="[ ]"; color="${NC}" ;;
                running) icon="[>]"; color="${YELLOW}" ;;
                done)    icon="[x]"; color="${GREEN}"; done_count=$((done_count + 1)) ;;
                timeout) icon="[!]"; color="${RED}"; done_count=$((done_count + 1)) ;;
                error)   icon="[E]"; color="${RED}"; done_count=$((done_count + 1)) ;;
                skipped) icon="[-]"; color="${BLUE}"; done_count=$((done_count + 1)) ;;
            esac
            elapsed=""
            if [ -n "${PHASE_START[$phase]:-}" ]; then
                end_time="${PHASE_END[$phase]:-$(date +%s)}"
                secs=$((end_time - PHASE_START[$phase]))
                elapsed="$(format_duration "$secs")"
            fi
            note="${PHASE_NOTE[$phase]:-}"
            [ -n "$note" ] && note=" (${note})"
            printf '  %b%s %-12s %s%s%b\n' "$color" "$icon" "$phase" "$elapsed" "$note" "${NC}" >&2
        done
    done
    printf ' Progress: %s/%s steps finished\n\n' "$done_count" "$total" >&2
}

# Draws to stderr, and only on a terminal: stdout is tee'd into the run log,
# where a redrawn progress bar would just be thousands of junk lines.
progressBar() {
    $IS_TTY || return 0
    [ -z "${2##*[!0-9]*}" ] && return 1
    local cols
    cols="$(stty size 2>/dev/null | cut -d ' ' -f 2)"
    [ -z "$cols" ] && cols=80
    local width=50
    [ "$cols" -gt 120 ] && width=100
    local filled=$((width == 100 ? $2 : ($2 / 2)))
    local empty=$((width - filled))
    local fill space
    fill="$(printf "%-${filled}s" "#" | tr ' ' '#')"
    space="$(printf "%-${empty}s" " ")"
    {
        printf "In progress: $1 Scan ($3 elapsed - $4 remaining)   \n"
        printf "[${fill}>${space}] $2%% done   \n"
        printf "\033[2A"
    } >&2
}

nmapProgressBar() {
    local output_file="$1"
    local refreshRate="${2:-1}"
    local timeout_secs="${3:-${TIMEOUT_NMAP_PORT}}"
    shift 3
    local outputFile="${output_file}"
    local tmpOutputFile="${outputFile}.tmp"
    local start_epoch nmap_rc=0 timed_out=false
    start_epoch="$(date +%s)"

    if $DRY_RUN; then
        printf "${YELLOW}[DRY-RUN] Would execute: %s${NC}\n" "$*" >&2
        return 0
    fi

    # A partial result from an interrupted run (no "Nmap done" footer) would
    # otherwise be waited on until the timeout. Keep it as evidence and scan
    # into the normal path again.
    if [ -e "${outputFile}" ] && ! grep -q "Nmap done at" "${outputFile}" 2>/dev/null; then
        if declare -F _keep_partial_nmap_output >/dev/null 2>&1; then
            _keep_partial_nmap_output "${outputFile}" || return 1
        else
            rm -f "${outputFile}" "${outputFile%.nmap}.xml" "${outputFile%.nmap}.gnmap"
        fi
    fi

    local nmap_pid=""
    if [ -e "${outputFile}" ]; then
        printf 'Reusing %s from an earlier run. This step sent no new traffic. For fresh results, choose a new folder with -o.\n' "${outputFile}"
    else
        # Own process group so timeouts/Ctrl+C kill nmap and its helpers.
        _spawn_group "$@" --stats-every "${refreshRate}s" >"${tmpOutputFile}" 2>&1
        nmap_pid="${SPAWNED_PID}"
        CHILD_PIDS["$nmap_pid"]=1
        CONTROL_PIDS["$nmap_pid"]=1
    fi
    if ${CONTROL_ACTIVE:-false}; then
        _control_start_reader
    fi

    while { [ ! -e "${outputFile}" ] || ! grep -q "Nmap done at" "${outputFile}" 2>/dev/null; } && \
          { [ ! -e "${tmpOutputFile}" ] || ! grep -i -q "quitting" "${tmpOutputFile}" 2>/dev/null; }; do

        if ${CONTROL_ACTIVE:-false}; then
            control_poll
            control_wait_if_paused
        fi

        # nmap exited without writing "Nmap done"/"QUITTING" (bad target,
        # resolution failure, crash): stop waiting instead of spinning until
        # the timeout.
        if [ -n "${nmap_pid}" ] && ! kill -0 "$nmap_pid" 2>/dev/null; then
            break
        fi

        local elapsed_secs
        if declare -F control_elapsed_active >/dev/null 2>&1; then
            elapsed_secs="$(control_elapsed_active "$start_epoch")"
        else
            elapsed_secs=$(( $(date +%s) - start_epoch ))
        fi
        if [ "$timeout_secs" -gt 0 ] && [ "$elapsed_secs" -ge "$timeout_secs" ]; then
            if [ -n "${nmap_pid}" ] && kill -0 "$nmap_pid" 2>/dev/null; then
                _kill_tree "$nmap_pid" TERM
                sleep 2
                _kill_tree "$nmap_pid" KILL
            fi
            log_warning "nmap scan timed out after ${timeout_secs}s"
            timed_out=true
            break
        fi

        local scanType percent elapsed remaining
        scanType="$(tail -n 2 "${tmpOutputFile}" 2>/dev/null | sed -n '/elapsed/s/.*undergoing \(.*\) Scan.*/\1/p')"
        percent="$(tail -n 2 "${tmpOutputFile}" 2>/dev/null | sed -n '/% done/s/.*About \(.*\)\..*% done.*/\1/p')"
        elapsed="$(tail -n 2 "${tmpOutputFile}" 2>/dev/null | sed -n '/elapsed/s/Stats: \(.*\) elapsed.*/\1/p')"
        remaining="$(tail -n 2 "${tmpOutputFile}" 2>/dev/null | sed -n '/remaining/s/.* (\(.*\) remaining.*/\1/p')"
        progressBar "${scanType:-No}" "${percent:-0}" "${elapsed:-0:00:00}" "${remaining:-0:00:00}"
        sleep "${refreshRate}"
    done
    $IS_TTY && printf "\033[0K\r\n\033[0K\r\n" >&2

    if ${CONTROL_ACTIVE:-false}; then
        _control_stop_reader
    fi
    if [ -n "${nmap_pid}" ]; then
        wait "$nmap_pid" 2>/dev/null
        nmap_rc=$?
        unset 'CHILD_PIDS[$nmap_pid]'
        unset 'CONTROL_PIDS[$nmap_pid]'
    fi

    if [ -e "${outputFile}" ]; then
        awk '/PORT.*STATE.*SERVICE/{found=1} found{if(/^# Nmap/){exit}; print}' "${outputFile}" \
            | awk '!/^SF(:|-)/ && !/^Read data files from:/' | grep -v 'service unrecognized despite'
    else
        cat "${tmpOutputFile}"
    fi
    rm -f "${tmpOutputFile}"

    $timed_out && return 124
    return $nmap_rc
}

log_warning() {
    printf "${YELLOW}[WARNING] $1${NC}\n" >&2
}

log_error() {
    printf "${RED}[ERROR] $1${NC}\n" >&2
}

log_info() {
    printf "${GREEN}[INFO] $1${NC}\n" >&2
}

# Send a completion notification to NOTIFY_WEBHOOK, if configured.
# Supports Slack/Discord incoming webhooks and a generic {"text": ...} JSON.
send_notification() {
    local message="$1"
    [ -z "${NOTIFY_WEBHOOK:-}" ] && return 0
    command -v curl >/dev/null 2>&1 || { log_warning "NOTIFY_WEBHOOK set but curl not found"; return 0; }

    if ${DRY_RUN:-false}; then
        printf "${YELLOW}[DRY-RUN] Would notify: %s${NC}\n" "${message}" >&2
        return 0
    fi

    # JSON-escape the message (backslash, double-quote, newline).
    local esc="${message//\\/\\\\}"
    esc="${esc//\"/\\\"}"
    esc="${esc//$'\n'/\\n}"

    local payload
    case "${NOTIFY_STYLE:-slack}" in
        discord) payload="{\"content\": \"${esc}\"}" ;;
        slack)   payload="{\"text\": \"${esc}\"}" ;;
        *)       payload="{\"text\": \"${esc}\"}" ;;
    esac

    curl -s -m 15 -X POST -H 'Content-Type: application/json' \
        -d "${payload}" "${NOTIFY_WEBHOOK}" >/dev/null 2>&1 \
        && log_info "Notification sent" \
        || log_warning "Failed to send notification"
}
