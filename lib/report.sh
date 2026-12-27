#!/usr/bin/env bash
# NmapReconFlow - Summary report generation

parse_nmap_ports() {
    local file="$1"
    [ -f "$file" ] || return 0
    awk '/^[0-9]+\//{
        split($1, a, "/"); port=a[1]; proto=a[2];
        state=$2; service=$3;
        # A compound state contains our field separator. Keep it in one column.
        gsub(/[|]/, " or ", state);
        ver=""; for(i=4;i<=NF;i++) ver=ver" "$i;
        gsub(/^[ \t]+|[ \t]+$/,"",ver);
        # The remote host controls this text. A "|" would shift every later
        # column of the report. The original stays in the .nmap file.
        gsub(/[|]/, "/", service); gsub(/[|]/, "/", ver);
        print port"|"proto"|"state"|"service"|"ver
    }' "$file"
}

# Extract unique CVE IDs from an nmap output file as "CVE-ID|confidence".
# Matches the ID token itself (vulners lines also carry the ID inside a URL,
# which must not produce a second, mangled entry).
parse_vulns_from_file() {
    local file="$1"
    local confidence="$2"
    [ -f "$file" ] || return 0
    grep -oE 'CVE-[0-9]{4}-[0-9]{4,}' "$file" 2>/dev/null | LC_ALL=C sort -u \
        | awk -v conf="$confidence" '{print $0 "|" conf}'
}

json_escape() {
    local val="$1"
    val="${val//\\/\\\\}"
    val="${val//\"/\\\"}"
    val="${val//\//\\/}"
    val="${val//$'\n'/\\n}"
    val="${val//$'\t'/\\t}"
    val="${val//$'\r'/\\r}"
    printf '%s' "$val"
}

yaml_escape() {
    local val="$1"
    val="${val//\\/\\\\}"
    val="${val//\"/\\\"}"
    val="${val//$'\n'/\\n}"
    val="${val//$'\t'/\\t}"
    val="${val//$'\r'/\\r}"
    printf '"%s"' "$val"
}

# Evidence labels. Keep the values stable: reports and JSON are read by tools.
#   observation:      confirmed (state exactly open) or uncertain
#   service_evidence: probe (version text), port_table (name only) or none
state_evidence() {
    case "$1" in
        open) printf 'confirmed' ;;
        *)    printf 'uncertain' ;;
    esac
}

service_evidence() {
    local service="$1" version="$2"
    if [ -z "$service" ] || [ "$service" = "unknown" ]; then
        printf 'none'
    elif [ -n "$version" ]; then
        printf 'probe'
    else
        printf 'port_table'
    fi
}

# JSON objects for recorded speed changes (see lib/control.sh).
_json_speed_changes() {
    local first=true epoch iso phase event detail from to
    [ -s "${PROGRESS_EVENTS_FILE:-.nmapReconFlow.events}" ] || return 0
    while IFS='|' read -r epoch iso phase event detail; do
        [ "$phase" = "run" ] && [ "$event" = "speed" ] || continue
        from="${detail#*from=}"; from="${from%%;*}"
        to="${detail#*to=}"; to="${to%%;*}"
        $first && first=false || printf ',\n'
        printf '    {\n      "time": "%s",\n      "from": "%s",\n      "to": "%s"\n    }' \
            "$(json_escape "$iso")" "$(json_escape "$from")" "$(json_escape "$to")"
    done < "${PROGRESS_EVENTS_FILE:-.nmapReconFlow.events}"
}

generate_json_report() {
    local host="$1"
    local scan_date="$2"
    local duration="$3"
    local json_file="summary.json"
    local json_tmp
    json_tmp="$(mktemp "./${json_file}.XXXXXX")" || {
        log_error "Cannot create a temporary JSON report. Check folder permissions."
        return 1
    }

    # Use nameref arrays passed via global scope
    local first=true
    local comma=""

    {
        printf '{\n'
        printf '  "target": "%s",\n' "$(json_escape "${host}")"
        printf '  "hostname": "%s",\n' "$(json_escape "${urlIP:-${host}}")"
        printf '  "os_detected": "%s",\n' "$(json_escape "${osType:-unknown}")"
        printf '  "scan_date": "%s",\n' "$(json_escape "${scan_date}")"
        printf '  "scan_duration_seconds": %d,\n' "${duration}"
        printf '  "scan_type": "%s",\n' "$(json_escape "${TYPE}")"
        printf '  "scan_profile": "%s",\n' "$(json_escape "${SCAN_PROFILE:-normal}")"
        printf '  "last_progress_saved": "%s",\n' "$(json_escape "$(progress_last_saved)")"

        # Ports array
        printf '  "ports": [\n'
        first=true
        for line in "${all_port_lines[@]}"; do
            IFS='|' read -r port proto state service ver source <<< "$line"
            $first && first=false || printf ',\n'
            printf '    {\n'
            printf '      "port": %s,\n' "${port}"
            printf '      "proto": "%s",\n' "$(json_escape "${proto}")"
            printf '      "state": "%s",\n' "$(json_escape "${state}")"
            printf '      "service": "%s",\n' "$(json_escape "${service}")"
            printf '      "version": "%s",\n' "$(json_escape "${ver}")"
            printf '      "observation": "%s",\n' "$(state_evidence "${state}")"
            printf '      "service_evidence": "%s",\n' "$(service_evidence "${service}" "${ver}")"
            printf '      "discovered_in": "%s"\n' "$(json_escape "${source}")"
            printf '    }'
        done
        printf '\n  ],\n'

        # Vulnerabilities array
        printf '  "vulnerabilities": [\n'
        first=true
        for v in "${vuln_lines[@]}"; do
            IFS='|' read -r vid conf <<< "$v"
            $first && first=false || printf ',\n'
            printf '    {\n'
            printf '      "id": "%s",\n' "$(json_escape "${vid}")"
            printf '      "confidence": "%s"\n' "$(json_escape "${conf}")"
            printf '    }'
        done
        printf '\n  ],\n'

        # Recon tools array
        printf '  "recon_tools": [\n'
        first=true
        for key in "${!RECON_TOOL_STATUS[@]}"; do
            local tool_name="${key%%_*}"
            local status="${RECON_TOOL_STATUS[$key]}"
            local dur="${RECON_TOOL_DURATION[$key]:-0}"
            $first && first=false || printf ',\n'
            printf '    {\n'
            printf '      "tool": "%s",\n' "$(json_escape "${tool_name}")"
            printf '      "status": "%s",\n' "$(json_escape "${status}")"
            printf '      "duration_seconds": %d\n' "${dur}"
            printf '    }'
        done
        printf '\n  ],\n'

        # Speed changes
        printf '  "speed_changes": [\n'
        _json_speed_changes
        printf '\n  ],\n'

        # Phases array
        printf '  "phases": [\n'
        first=true
        for phase in "${SCAN_PHASES[@]}"; do
            local pstatus="${PHASE_STATUS[$phase]:-pending}"
            local pdur=0
            if [ -n "${PHASE_START[$phase]:-}" ] && [ -n "${PHASE_END[$phase]:-}" ]; then
                pdur=$((PHASE_END[$phase] - PHASE_START[$phase]))
            fi
            $first && first=false || printf ',\n'
            printf '    {\n'
            printf '      "name": "%s",\n' "$(json_escape "${phase}")"
            printf '      "status": "%s",\n' "$(json_escape "${pstatus}")"
            printf '      "duration_seconds": %d\n' "${pdur}"
            printf '    }'
        done
        printf '\n  ]\n'

        printf '}\n'
    } > "${json_tmp}" || {
        rm -f "${json_tmp}" 2>/dev/null
        log_error "Could not write ${json_file}. The previous file was kept."
        return 1
    }
    if ! mv -f "${json_tmp}" "${json_file}" 2>/dev/null; then
        rm -f "${json_tmp}" 2>/dev/null
        log_error "Could not replace ${json_file}. The previous file was kept."
        return 1
    fi

    printf "${GREEN}JSON report saved to: ${OUTPUTDIR}/${json_file}${NC}\n"
}

# Parse a target's nmap/*.nmap results (run from inside the target's output
# directory) into two arrays in the CALLER's scope (dynamic scoping; declare
# them first): all_port_lines ("port|proto|state|service|version|source")
# and vuln_lines ("CVE-ID|confidence"). Shared by the report, exports,
# explore and diff so every view agrees.
collect_scan_data() {
    local host="$1"
    local -A port_source=()
    all_port_lines=()
    local port proto state service ver cve conf

    if [ -f "nmap/Port_${host}.nmap" ]; then
        while IFS='|' read -r port proto state service ver; do
            [ -z "$port" ] && continue
            port_source["${port}/${proto}"]="port_scan"
            all_port_lines+=("${port}|${proto}|${state}|${service}|${ver}|port_scan")
        done < <(parse_nmap_ports "nmap/Port_${host}.nmap")
    fi

    if [ -f "nmap/Script_${host}.nmap" ]; then
        while IFS='|' read -r port proto state service ver; do
            [ -z "$port" ] && continue
            if [ -z "${port_source[${port}/${proto}]:-}" ]; then
                port_source["${port}/${proto}"]="script_scan"
                all_port_lines+=("${port}|${proto}|${state}|${service}|${ver}|script_scan")
            else
                # Update version info from script scan (more detailed)
                local idx
                for idx in "${!all_port_lines[@]}"; do
                    if [[ "${all_port_lines[$idx]}" == "${port}|${proto}|"* ]]; then
                        all_port_lines[$idx]="${port}|${proto}|${state}|${service}|${ver}|${port_source[${port}/${proto}]}"
                        break
                    fi
                done
            fi
        done < <(parse_nmap_ports "nmap/Script_${host}.nmap")
    fi

    if [ -f "nmap/Full_${host}.nmap" ]; then
        while IFS='|' read -r port proto state service ver; do
            [ -z "$port" ] && continue
            if [ -z "${port_source[${port}/${proto}]:-}" ]; then
                port_source["${port}/${proto}"]="full_scan"
                all_port_lines+=("${port}|${proto}|${state}|${service}|${ver}|full_scan")
            fi
        done < <(parse_nmap_ports "nmap/Full_${host}.nmap")
    fi

    if [ -f "nmap/Full_Extra_${host}.nmap" ]; then
        while IFS='|' read -r port proto state service ver; do
            [ -z "$port" ] && continue
            if [ -z "${port_source[${port}/${proto}]:-}" ]; then
                port_source["${port}/${proto}"]="full_scan"
                all_port_lines+=("${port}|${proto}|${state}|${service}|${ver}|full_scan")
            else
                local idx
                for idx in "${!all_port_lines[@]}"; do
                    if [[ "${all_port_lines[$idx]}" == "${port}|${proto}|"* ]]; then
                        all_port_lines[$idx]="${port}|${proto}|${state}|${service}|${ver}|${port_source[${port}/${proto}]}"
                        break
                    fi
                done
            fi
        done < <(parse_nmap_ports "nmap/Full_Extra_${host}.nmap")
    fi

    if [ -f "nmap/UDP_${host}.nmap" ]; then
        while IFS='|' read -r port proto state service ver; do
            [ -z "$port" ] && continue
            if [ -z "${port_source[${port}/${proto}]:-}" ]; then
                port_source["${port}/${proto}"]="udp_scan"
                all_port_lines+=("${port}|${proto}|${state}|${service}|${ver}|udp_scan")
            fi
        done < <(parse_nmap_ports "nmap/UDP_${host}.nmap")
    fi

    # UDP script/version scan refines UDP service info.
    if [ -f "nmap/UDP_Extra_${host}.nmap" ]; then
        while IFS='|' read -r port proto state service ver; do
            [ -z "$port" ] && continue
            if [ -z "${port_source[${port}/${proto}]:-}" ]; then
                port_source["${port}/${proto}"]="udp_scan"
                all_port_lines+=("${port}|${proto}|${state}|${service}|${ver}|udp_scan")
            else
                local idx
                for idx in "${!all_port_lines[@]}"; do
                    if [[ "${all_port_lines[$idx]}" == "${port}|${proto}|"* ]]; then
                        all_port_lines[$idx]="${port}|${proto}|${state}|${service}|${ver}|${port_source[${port}/${proto}]}"
                        break
                    fi
                done
            fi
        done < <(parse_nmap_ports "nmap/UDP_Extra_${host}.nmap")
    fi

    # Collect vulnerabilities
    vuln_lines=()
    if [ -f "nmap/CVEs_${host}.nmap" ]; then
        while IFS='|' read -r cve conf; do
            [ -z "$cve" ] && continue
            vuln_lines+=("${cve}|confirmed")
        done < <(parse_vulns_from_file "nmap/CVEs_${host}.nmap" "confirmed")
    fi
    if [ -f "nmap/Vulns_${host}.nmap" ]; then
        while IFS='|' read -r cve conf; do
            [ -z "$cve" ] && continue
            local already=false
            local v
            for v in "${vuln_lines[@]}"; do
                [[ "$v" == "${cve}|"* ]] && already=true && break
            done
            $already || vuln_lines+=("${cve}|probable")
        done < <(parse_vulns_from_file "nmap/Vulns_${host}.nmap" "probable")
    fi

}

# Set the caller's local status, meaning and elapsed for both report formats.
report_phase_detail() {
    local phase="$1"
    status="${PHASE_STATUS[$phase]:-pending}"
    case "$status" in
        done)
            meaning='Finished'
            [ -z "${PHASE_NOTE[$phase]:-}" ] || meaning="Finished: ${PHASE_NOTE[$phase]}"
            [[ "$phase" != Recon ]] || meaning='Suggestions prepared for review only' ;;
        error) meaning='Failed. Any saved results may be partial.' ;;
        timeout) meaning='Time limit reached. Results may be partial.' ;;
        skipped)
            case "${PHASE_NOTE[$phase]:-}" in
                resumed) meaning='Previously completed. No fresh result.' ;;
                'needs root') meaning='Skipped because permission was unavailable.' ;;
                'discovery did not run') meaning='Skipped because no discovery result was available.' ;;
                'port discovery did not finish') meaning='Skipped because port discovery did not finish.' ;;
                'UDP discovery did not finish') meaning='Skipped because UDP discovery did not finish.' ;;
                *) meaning='Skipped. No new result from this step.' ;;
            esac ;;
        running) meaning='No finish was recorded.' ;;
        *) meaning='No outcome recorded. Completion is unknown.' ;;
    esac
    elapsed="n/a"
    if [[ -n "${PHASE_START[$phase]:-}" && -n "${PHASE_END[$phase]:-}" ]]; then
        elapsed="$(format_duration $((PHASE_END[$phase] - PHASE_START[$phase])))"
    fi
}

# Explain the recorded outcomes without inferring success from the presence of files.
report_phase_summary() {
    local phase status meaning elapsed
    local completed=0 total=${#SCAN_PHASES[@]}
    local -a rows=()
    echo '## What finished?'
    echo
    if (( total == 0 )); then
        echo 'No phase history is available. Completion is unknown.'
        echo
        return
    fi
    for phase in "${SCAN_PHASES[@]}"; do
        report_phase_detail "$phase"
        [[ "$status" != 'done' ]] || completed=$((completed + 1))
        rows+=("| $phase | $meaning | $elapsed |")
    done
    printf '**Steps finished in this run: %d of %d.**\n\n' "$completed" "$total"
    echo '| Step | Outcome | Time |'
    echo '| --- | --- | --- |'
    printf '%s\n' "${rows[@]}"
    echo
    echo 'The results below can include files from earlier runs. Missing information is unknown.'
    echo
}

generate_report() {
    local host="$1"
    local report_file="summary.md"

    $GENERATE_REPORT || return 0

    printf "${GREEN}Generating summary report...${NC}\n"

    local scan_date
    scan_date="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S')"

    local elapsedEnd
    elapsedEnd="$(date +%s)"
    local duration=$((elapsedEnd - elapsedStart))

    declare -a all_port_lines=()
    declare -a vuln_lines=()
    collect_scan_data "${host}"

    local confirmed=0 uncertain=0 probe=0 port_table=0 not_identified=0
    local line obs sev _port _proto state service ver source
    if [ "${#all_port_lines[@]}" -gt 0 ]; then
        for line in "${all_port_lines[@]}"; do
            IFS='|' read -r _port _proto state service ver source <<< "$line"
            obs="$(state_evidence "${state}")"
            sev="$(service_evidence "${service}" "${ver}")"
            if [ "$obs" = "confirmed" ]; then confirmed=$((confirmed + 1)); else uncertain=$((uncertain + 1)); fi
            case "$sev" in
                probe)      probe=$((probe + 1)) ;;
                port_table) port_table=$((port_table + 1)) ;;
                *)          not_identified=$((not_identified + 1)) ;;
            esac
        done
    fi

    local report_tmp
    report_tmp="$(mktemp "./${report_file}.XXXXXX")" || {
        log_error "Cannot create a temporary report. Check folder permissions."
        return 1
    }

    # --- Write the report ---
    {
        # YAML front matter
        echo "---"
        echo "target: $(yaml_escape "${host}")"
        echo "hostname: $(yaml_escape "${urlIP:-${host}}")"
        echo "os_detected: $(yaml_escape "${osType:-unknown}")"
        echo "scan_date: \"${scan_date}\""
        echo "scan_duration_seconds: ${duration}"
        echo "scan_type: $(yaml_escape "${TYPE}")"
        echo "scan_profile: $(yaml_escape "${SCAN_PROFILE:-normal}")"
        echo "last_progress_saved: $(yaml_escape "$(progress_last_saved)")"
        echo "ports:"
        for line in "${all_port_lines[@]}"; do
            IFS='|' read -r port proto state service ver source <<< "$line"
            echo "  - port: ${port}"
            echo "    proto: $(yaml_escape "${proto}")"
            echo "    state: $(yaml_escape "${state}")"
            echo "    service: $(yaml_escape "${service}")"
            echo "    version: $(yaml_escape "${ver}")"
            echo "    observation: $(state_evidence "${state}")"
            echo "    service_evidence: $(service_evidence "${service}" "${ver}")"
            echo "    discovered_in: ${source}"
        done
        if [ ${#vuln_lines[@]} -gt 0 ]; then
            echo "vulnerabilities:"
            for v in "${vuln_lines[@]}"; do
                IFS='|' read -r vid conf <<< "$v"
                echo "  - id: ${vid}"
                echo "    confidence: ${conf}"
            done
        else
            echo "vulnerabilities: []"
        fi
        echo "recon_tools:"
        for key in "${!RECON_TOOL_STATUS[@]}"; do
            local tool_name="${key%%_*}"
            local status="${RECON_TOOL_STATUS[$key]}"
            local dur="${RECON_TOOL_DURATION[$key]:-0}"
            echo "  - tool: ${tool_name}"
            echo "    status: ${status}"
            echo "    duration_seconds: ${dur}"
        done
        if declare -F progress_has_speed_changes >/dev/null 2>&1 && progress_has_speed_changes; then
            echo "speed_changes:"
            progress_speed_yaml "  "
        else
            echo "speed_changes: []"
        fi
        echo "phases:"
        for phase in "${SCAN_PHASES[@]}"; do
            local pstatus="${PHASE_STATUS[$phase]:-pending}"
            local pdur=0
            if [ -n "${PHASE_START[$phase]:-}" ] && [ -n "${PHASE_END[$phase]:-}" ]; then
                pdur=$((PHASE_END[$phase] - PHASE_START[$phase]))
            fi
            echo "  - name: ${phase}"
            echo "    status: ${pstatus}"
            echo "    duration_seconds: ${pdur}"
        done
        echo "---"
        echo ""

        # Markdown body
        echo "# Reconnaissance Report: ${host}"
        echo ""
        echo "**Date:** $(date '+%Y-%m-%d %H:%M')  "
        echo "**Duration:** $(format_duration ${duration})  "
        echo "**OS Detection:** ${osType:-unknown}  "
        echo "**Scan Type:** ${TYPE}  "
        echo "**Scan Profile:** ${SCAN_PROFILE:-normal}  "
        echo "**Last progress saved:** $(progress_last_saved)  "
        echo ""

        report_phase_summary
        echo "## Discovery and service identification"
        echo
        echo "Discovery asks which ports answer. Service identification asks which software uses a port that discovery confirmed."
        echo "A step can finish without finding anything. That is different from a step that failed or did not run."
        echo
        printf '**Confirmed open ports: %d. Uncertain port states: %d.**\n\n' "${confirmed:-0}" "${uncertain:-0}"
        printf '**Service identified by a probe: %d. Name from the port number only (a guess): %d. Not identified: %d.**\n\n' \
            "${probe:-0}" "${port_table:-0}" "${not_identified:-0}"
        echo "A port that is not listed was outside this scan or was not reported as open. This is not the same as closed: it may be filtered or unchecked."
        echo "A service name without version text can come from the port number alone. Treat it as a guess until a probe confirms it."
        echo
        echo "## What do the results mean?"
        echo
        echo "An open port means a service was reachable at the time of observation."
        echo "A state such as **open or filtered** means the evidence could not distinguish those possibilities."
        echo "A service name or version can be an estimate. An open port alone does not establish a vulnerability."
        echo
        if [ ${#all_port_lines[@]} -eq 0 ]; then
            echo "No individual port records were available. This does not mean all ports were closed."
            echo
        fi
        if [ ${#vuln_lines[@]} -eq 0 ]; then
            echo "No CVE references were recorded. This does not establish that the system is secure."
            echo
        fi

        # Port observations
        if [ ${#all_port_lines[@]} -gt 0 ]; then
            echo "## Recorded port states"
            echo ""
            echo "| Port | Proto | State | Service | Version | Discovered In | Observation | Service evidence |"
            echo "|------|-------|-------|---------|---------|---------------|-------------|------------------|"
            for line in "${all_port_lines[@]}"; do
                IFS='|' read -r port proto state service ver source <<< "$line"
                echo "| ${port} | ${proto} | ${state} | ${service} | ${ver} | ${source} | $(state_evidence "${state}") | $(service_evidence "${service}" "${ver}") |"
            done
            echo ""

            echo "## Where port records came from"
            echo ""
            local scan_names=("port_scan:Port Scan" "script_scan:Script Scan" "full_scan:Full Scan" "udp_scan:UDP Scan")
            for sn in "${scan_names[@]}"; do
                local skey="${sn%%:*}"
                local slabel="${sn#*:}"
                local found_ports=""
                for line in "${all_port_lines[@]}"; do
                    IFS='|' read -r port proto state service ver source <<< "$line"
                    if [ "$source" = "$skey" ]; then
                        [ -n "$found_ports" ] && found_ports+=", "
                        found_ports+="${port}/${proto}"
                    fi
                done
                [ -n "$found_ports" ] && echo "- **${slabel}**: ${found_ports}"
            done
            echo ""
        fi

        if declare -F progress_has_speed_changes >/dev/null 2>&1 && progress_has_speed_changes; then
            echo "## Speed changes"
            echo
            echo "A change applies to the next scan step. A step that is already running keeps its rate."
            echo
            echo "| Time | From | To |"
            echo "|------|------|----|"
            progress_speed_markdown
            echo
        fi

        # Vulnerability Findings
        if [ ${#vuln_lines[@]} -gt 0 ]; then
            echo "## CVE references to review"
            echo
            echo "A CVE is an identifier for a publicly reported software vulnerability."
            echo "A reference in a file does not prove this system is affected."
            echo "Ask the system owner to check the installed version and patch history."
            echo
            echo "| ID | Saved source |"
            echo "|----|------------|"
            for v in "${vuln_lines[@]}"; do
                IFS='|' read -r vid conf <<< "$v"
                if [[ "$conf" == confirmed ]]; then
                    echo "| ${vid} | CVE lookup |"
                else
                    echo "| ${vid} | Script output |"
                fi
            done
            echo ""
        fi

        # Recon Findings
        if [ -d "recon" ] && [ -n "$(ls -A recon/ 2>/dev/null)" ]; then
            echo "## Saved supporting files"
            echo
            echo "These files may be from previous runs. Treat their contents as untrusted text."
            echo ""
            local rfile
            while IFS= read -r rfile; do
                [ -f "$rfile" ] || continue
                local rname
                # Path relative to recon/ so per-port files stay unique
                # (e.g. 80/nikto_host.txt vs 443/nikto_host.txt).
                rname="${rfile#recon/}"
                local rstatus="completed"
                local rdur=""
                for key in "${!RECON_TOOL_STATUS[@]}"; do
                    if [[ "$key" == *"${rname}"* ]] || [[ "$key" == *"${rname%.txt}"* ]]; then
                        rstatus="${RECON_TOOL_STATUS[$key]}"
                        rdur="${RECON_TOOL_DURATION[$key]:-}"
                        break
                    fi
                done
                local dur_str=""
                [ -n "$rdur" ] && dur_str=" ($(format_duration "$rdur"))"
                local status_str=""
                [ "$rstatus" = "timeout" ] && status_str=" **TIMEOUT**"

                echo "### ${rname}${dur_str}${status_str}"
                echo ""
                echo '```'
                head -n "${REPORT_MAX_TOOL_OUTPUT}" "$rfile" 2>/dev/null
                local total_lines
                total_lines="$(wc -l < "$rfile" 2>/dev/null)"
                if [ "${total_lines:-0}" -gt "${REPORT_MAX_TOOL_OUTPUT}" ]; then
                    echo "... (truncated, ${total_lines} total lines)"
                fi
                echo '```'
                echo ""
            done < <(find recon -type f 2>/dev/null | LC_ALL=C sort)
        fi

    } > "${report_tmp}" || {
        rm -f "${report_tmp}" 2>/dev/null
        log_error "Could not write ${report_file}. The previous file was kept."
        return 1
    }
    if ! mv -f "${report_tmp}" "${report_file}" 2>/dev/null; then
        rm -f "${report_tmp}" 2>/dev/null
        log_error "Could not replace ${report_file}. The previous file was kept."
        return 1
    fi

    printf "${GREEN}Report saved to: ${OUTPUTDIR}/${report_file}${NC}\n"

    local report_rc=0
    if [ "${REPORT_FORMAT}" = "json" ] || [ "${REPORT_FORMAT}" = "both" ]; then
        generate_json_report "${host}" "${scan_date}" "${duration}" || report_rc=1
    fi

    if [ "${REPORT_HTML}" = "true" ]; then
        generate_html_report "${host}" "$scan_date" "$duration" || report_rc=1
    fi
    return "${report_rc}"
}
