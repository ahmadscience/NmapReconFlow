#!/usr/bin/env bash
# NmapReconFlow - Multi-target campaign orchestration

run_single_target() {
    local target="$1"
    local target_dir="$2"

    mkdir -p "${target_dir}" || return 1
    cd "${target_dir}" || return 1
    mkdir -p nmap/ || return 1

    HOST="$target"
    OUTPUTDIR="$target_dir"
    elapsedStart="$(date +%s)"
    commonPorts=""
    allPorts=""
    udpPorts=""
    extraPorts=""
    urlIP=""
    subnet=""
    osType=""
    nmapType=""
    pingable=true
    RECON_TOOL_STATUS=()
    RECON_TOOL_DURATION=()
    DNSSERVER=""
    DNSSTRING=""
    SCAN_PHASES=()
    PHASE_STATUS=()
    PHASE_START=()
    PHASE_END=()
    PHASE_NOTE=()
    CHILD_PIDS=()
    CONTROL_PIDS=()
    CONTROL_ACTIVE=false
    CONTROL_PAUSED=false
    CONTROL_PAUSE_TOTAL=0
    CONTROL_READER_PID=""
    PROGRESS_LAST_EPOCH=""
    PROGRESS_LAST_ISO=""
    PROGRESS_RUN_STATE="running"
    SINGLE_TARGET_RUN=false
    detect_dns_server

    # Per-target run log, like single-target mode.
    main > >(tee "nmapReconFlow_${target}_${TYPE}.txt")
    local rc=$?
    local tee_pid=$!
    wait "${tee_pid}" 2>/dev/null || true
    return ${rc}
}

# Read only this project's complete YAML header. Older reports did not
# include a state per port, so their open count cannot be established.
_summary_counts() {
    local file="$1" counts
    if [[ -f "$file" && ! -L "$file" ]] && counts="$(awk '
        NR == 1 { if ($0 != "---") exit 1; next }
        /^---$/ {
            if (!ports || !refs) exit 1
            print (rows == states ? opened + 0 : "null"), ids + 0
            complete = 1
            exit
        }
        /^ports:$/ { ports = 1; section = "ports"; next }
        /^vulnerabilities:( \[\])?$/ { refs = 1; section = "refs"; next }
        /^[^ ]/ { section = "" }
        section == "ports" && /^  - port: / { rows++; next }
        section == "ports" && /^    state: / { states++; if ($2 == "\"open\"") opened++ }
        section == "refs" && /^  - id: / { ids++ }
        END { if (!complete) exit 1 }
    ' "$file" 2>/dev/null)"; then
        printf '%s\n' "$counts"
    else
        echo "null null"
    fi
}

run_campaign() {
    local targets_file="$1"
    local parallelism="${CAMPAIGN_PARALLEL:-1}"
    local campaign_dir line confirm=false
    campaign_dir="${CAMPAIGN_ROOT:-.}/campaign_$(date +%Y%m%d_%H%M%S)"
    campaign_dir="${campaign_dir#./}"

    if [ ! -f "$targets_file" ] || [ ! -r "$targets_file" ]; then
        log_error "Targets file not found or not readable: ${targets_file}"
        exit 1
    fi

    # Accept newlines, commas and spaces, in any mixture. Ranges expand here
    # (offline: nmap -sL -n) so the preview shows real address counts.
    TL_INPUT=()
    while IFS= read -r line; do
        [ -n "$line" ] && TL_INPUT+=("$line")
    done < <(split_target_entries < "$targets_file")

    if ! parse_target_list true "$targets_file"; then
        log_error "No valid targets found in ${targets_file}. Nothing was scanned."
        exit 1
    fi

    if [ -t 0 ] && [ -t 1 ] && ! ${AUTOPILOT:-false}; then
        confirm=true
    fi
    if ! print_target_preview "${TARGET_LIST_LABEL:-$targets_file}" "$confirm"; then
        printf 'Stopped. Nothing was scanned. The target list was not changed.\n'
        exit 2
    fi

    local -a targets=("${TL_TARGETS[@]}")
    local total=${#targets[@]}

    if [ "$parallelism" -gt 1 ]; then
        CONTROL_ALLOWED=false
        printf 'Live pause and speed controls are off because targets run in parallel.\n'
    fi

    mkdir -p "${campaign_dir}" || { log_error "Cannot create ${campaign_dir}"; exit 1; }

    printf "${GREEN}${BOLD}=== NmapReconFlow Campaign ===${NC}\n"
    printf "${YELLOW}Targets: ${total} | Type: ${TYPE} | Parallelism: ${parallelism}${NC}\n"
    printf "${YELLOW}Output: ${campaign_dir}/${NC}\n\n"

    declare -A campaign_status=()
    declare -A campaign_start=()
    declare -A campaign_end=()
    local completed=0

    if [ "$parallelism" -le 1 ]; then
        local idx=0
        for target in "${targets[@]}"; do
            ((idx++))
            printf "\n${GREEN}=== Campaign: Target ${idx}/${total}: ${target} ===${NC}\n\n"

            campaign_status["$target"]="running"
            campaign_start["$target"]="$(date +%s)"

            # Background + wait (not a foreground subshell) so our INT/TERM
            # trap fires immediately and can stop the worker. The explicit
            # <&0 keeps the terminal as stdin (bash would otherwise give a
            # background job /dev/null) for the interactive recon prompt.
            (run_single_target "$target" "${campaign_dir}/${target}") <&0 &
            local wpid=$!
            CHILD_PIDS["$wpid"]=1
            wait "$wpid"
            local rc=$?
            unset 'CHILD_PIDS[$wpid]'

            campaign_end["$target"]="$(date +%s)"
            if [ $rc -eq 0 ]; then
                campaign_status["$target"]="done"
            else
                campaign_status["$target"]="error"
            fi
            ((completed++))
            printf "${GREEN}=== Campaign: ${completed}/${total} targets complete ===${NC}\n"
        done
    else
        declare -A pid_to_target=()

        # Reap finished jobs with a per-PID wait so each target gets its real
        # exit code. Portable to bash 4.3 (wait -n -p needs bash 5.1).
        _campaign_reap() {
            local pid rc ft
            for pid in "${!pid_to_target[@]}"; do
                kill -0 "$pid" 2>/dev/null && continue
                wait "$pid" 2>/dev/null
                rc=$?
                ft="${pid_to_target[$pid]}"
                campaign_end["$ft"]="$(date +%s)"
                if [ $rc -eq 0 ]; then
                    campaign_status["$ft"]="done"
                else
                    campaign_status["$ft"]="error"
                fi
                unset 'pid_to_target[$pid]'
                unset 'CHILD_PIDS[$pid]'
                ((completed++))
                printf "${GREEN}=== Campaign: ${ft} finished (${completed}/${total}) ===${NC}\n"
            done
        }

        local idx=0
        for target in "${targets[@]}"; do
            ((idx++))

            while [ "${#pid_to_target[@]}" -ge "$parallelism" ]; do
                _campaign_reap
                [ "${#pid_to_target[@]}" -ge "$parallelism" ] && sleep 1
            done

            printf "${GREEN}=== Campaign: Starting ${target} (${idx}/${total}) ===${NC}\n"

            campaign_status["$target"]="running"
            campaign_start["$target"]="$(date +%s)"

            (run_single_target "$target" "${campaign_dir}/${target}" > "${campaign_dir}/${target}.log" 2>&1) &
            pid_to_target[$!]="$target"
            CHILD_PIDS[$!]=1
        done

        while [ "${#pid_to_target[@]}" -gt 0 ]; do
            _campaign_reap
            [ "${#pid_to_target[@]}" -gt 0 ] && sleep 1
        done
    fi

    _campaign_generate_summary "${campaign_dir}" "${targets[*]}" campaign_status campaign_start campaign_end

    if [ "${GENERATE_EXPORTS}" = "true" ] && ! ${DRY_RUN}; then
        export_campaign "${campaign_dir}"
    fi

    printf "\n${GREEN}${BOLD}=== Campaign Complete ===${NC}\n"
    printf "${YELLOW}Results in: ${campaign_dir}/${NC}\n"
    printf "${YELLOW}Summary: ${campaign_dir}/campaign_summary.md${NC}\n"

    local ft failed=0
    for ft in "${targets[@]}"; do
        [ "${campaign_status[$ft]:-}" = "done" ] || failed=$((failed + 1))
    done
    send_notification "NmapReconFlow campaign complete: ${total} target(s), ${failed} with errors, type ${TYPE}. Results in ${campaign_dir}/"

    if [ "${failed}" -gt 0 ]; then
        printf 'Targets with errors: %d of %d. Exit code 1.\n' "${failed}" "${total}"
        return 1
    fi
    return 0
}

_campaign_generate_summary() {
    local campaign_dir="$1"
    local targets_str="$2"
    local -n _status=$3
    local -n _start=$4
    local -n _end=$5

    read -ra _targets <<< "$targets_str"
    local summary_file="${campaign_dir}/campaign_summary.md"
    local -A saved_counts=()
    local target port_count vuln_count

    {
        echo "---"
        echo "campaign_date: \"$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S')\""
        echo "scan_type: $(yaml_escape "${TYPE}")"
        echo "total_targets: ${#_targets[@]}"
        echo "targets:"
        for target in "${_targets[@]}"; do
            local status="${_status[$target]:-unknown}"
            local dur=0
            if [ -n "${_start[$target]:-}" ] && [ -n "${_end[$target]:-}" ]; then
                dur=$((_end[$target] - _start[$target]))
            fi
            echo "  - host: $(yaml_escape "${target}")"
            echo "    status: ${status}"
            echo "    duration_seconds: ${dur}"

            saved_counts[$target]="$(_summary_counts "${campaign_dir}/${target}/summary.md")"
            read -r port_count vuln_count <<< "${saved_counts[$target]}"
            echo "    open_ports: ${port_count}"
            echo "    vulnerabilities: ${vuln_count}"
        done
        echo "---"
        echo ""

        echo "# Campaign Summary"
        echo ""
        echo "**Date:** $(date '+%Y-%m-%d %H:%M')  "
        echo "**Scan Type:** ${TYPE}  "
        echo "**Targets:** ${#_targets[@]}  "
        echo ""

        echo "## Results"
        echo ""
        echo "The status describes the overall job. **Done** means no step failed or timed out, but steps can still be skipped. **Error** means that at least one step failed."
        echo "Read **What finished?** in each summary.md for details."
        echo
        echo "**Unknown** means the saved report is missing, incomplete or lacks the required fields."
        echo "**0** means no matching entries were recorded. A CVE reference alone cannot prove a vulnerability."
        echo
        echo "| Target | Job status | Duration | Recorded open ports | CVE references |"
        echo "|--------|--------|----------|------------|-------|"

        for target in "${_targets[@]}"; do
            local status="${_status[$target]:-unknown}"
            local dur="--"
            if [ -n "${_start[$target]:-}" ] && [ -n "${_end[$target]:-}" ]; then
                dur="$(format_duration $((_end[$target] - _start[$target])))"
            fi
            read -r port_count vuln_count <<< "${saved_counts[$target]}"
            [[ "$port_count" != null ]] || port_count="Unknown"
            [[ "$vuln_count" != null ]] || vuln_count="Unknown"
            echo "| ${target} | ${status} | ${dur} | ${port_count} | ${vuln_count} |"
        done
        echo ""
    } > "$summary_file"
}
