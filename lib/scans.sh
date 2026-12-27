#!/usr/bin/env bash
# NmapReconFlow - Nmap scan functions

# Fast full-range port discovery feeding nmap.
# Sets discoveredPorts to a comma-separated open-port list, or empty. Call it
# directly, not in $(...): a subshell loses the signal handlers and Ctrl+C
# would leave the discovery tool running.
# Controlled by FAST_DISCOVERY (none|rustscan|naabu|masscan).
fastDiscovery() {
    local host="$1"
    discoveredPorts=""
    [ "${FAST_DISCOVERY:-none}" = "none" ] && return 1

    local tool="${FAST_DISCOVERY}"
    if ! command -v "${tool}" >/dev/null 2>&1; then
        log_warning "FAST_DISCOVERY=${tool} but ${tool} not found; falling back to nmap -p-"
        return 1
    fi

    local outfile="nmap/FastDiscovery_${host}.txt"
    printf "${YELLOW}Fast port discovery with ${tool}...${NC}\n" >&2

    if $DRY_RUN; then
        printf "${YELLOW}[DRY-RUN] Would run ${tool} discovery on ${host}${NC}\n" >&2
        return 1
    fi

    local ports=""
    case "${tool}" in
        rustscan)
            run_with_timeout "${TIMEOUT_NMAP_PORT}" "rustscan" \
                rustscan -a "${host}" -g --ulimit 5000 >"${outfile}" 2>/dev/null || true
            # rustscan -g form: "host -> [22,80,443]"
            ports="$(sed -n 's/.*-> \[\(.*\)\].*/\1/p' "${outfile}" | head -n 1)"
            ;;
        naabu)
            run_with_timeout "${TIMEOUT_NMAP_PORT}" "naabu" \
                naabu -host "${host}" -silent -rate "${FAST_DISCOVERY_RATE}" >"${outfile}" 2>/dev/null || true
            # naabu lines: "host:port"
            ports="$(awk -F: '/^[^ ]+:[0-9]+$/ {print $NF}' "${outfile}" | paste -sd, -)"
            ;;
        masscan)
            run_with_timeout "${TIMEOUT_NMAP_PORT}" "masscan" \
                masscan "${host}" -p1-65535 --rate "${FAST_DISCOVERY_RATE}" >"${outfile}" 2>/dev/null || true
            # masscan lines: "Discovered open port 80/tcp on ..."
            ports="$(sed -n 's/.*port \([0-9]*\)\/.*/\1/p' "${outfile}" | paste -sd, -)"
            ;;
    esac

    if [ -n "${ports}" ]; then
        printf "${GREEN}Fast discovery found ports: ${ports}${NC}\n" >&2
        discoveredPorts="${ports}"
        return 0
    fi

    log_warning "Fast discovery found no ports; falling back to nmap -p-"
    return 1
}

networkScan() {
    local rc=0
    printf -- "${GREEN}---------------------Starting Network Scan---------------------\n"
    printf "${NC}\n"

    local origHOST="${HOST}"
    HOST="${urlIP:-$HOST}"

    if [ -z "${subnet}" ]; then
        printf "${YELLOW}Network scan needs an IPv4 target (or a hostname that resolves to one). Skipping.${NC}\n\n"
        HOST="${origHOST}"
        return 125
    fi

    if ! $REMOTE; then
        nmapProgressBar "nmap/Network_${HOST}.nmap" 1 "${TIMEOUT_NMAP_PORT}" \
            ${nmapType} -T"${NMAP_TIMING}" --max-retries "${NMAP_MAX_RETRIES}" \
            --max-rate "${NMAP_MAX_RATE}" --max-scan-delay "$(nmap_delay_arg)" -n -sn \
            $(nmap_output_flags "nmap/Network_${HOST}") "${subnet}/24" || rc=$?
        printf "${YELLOW}Found the following live hosts:${NC}\n\n"
        grep -v '#' "nmap/Network_${HOST}.nmap" | grep "$(echo "$subnet" | sed 's/..$//')" | awk '{print $5}'
    elif $pingable; then
        echo >"nmap/Network_${HOST}.nmap"
        local ip
        for ip in $(seq 0 254); do
            is_excluded "${subnet%.0}.${ip}" && continue
            (ping -c 1 -${PING_TIMEOUT_FLAG} 1 "$(echo "$subnet" | sed 's/..$//').$ip" 2>/dev/null | grep 'stat' -A1 | xargs | grep -v ', 0.*received' | awk '{print $2}' >>"nmap/Network_${HOST}.nmap") &
        done
        wait
        sed_inplace '/^$/d' "nmap/Network_${HOST}.nmap"
        sort -t . -k 3,3n -k 4,4n -o "nmap/Network_${HOST}.nmap" "nmap/Network_${HOST}.nmap"
        cat "nmap/Network_${HOST}.nmap"
    else
        printf "${YELLOW}No ping detected.. TCP Network Scan is not implemented yet in Remote mode.\n${NC}"
    fi

    HOST="${origHOST}"

    echo
    echo
    echo
    return ${rc}
}

portScan() {
    local rc=0
    printf -- "${GREEN}---------------------Starting Port Scan-----------------------\n"
    printf "${NC}\n"

    if ! $REMOTE; then
        nmapProgressBar "nmap/Port_${HOST}.nmap" 1 "${TIMEOUT_NMAP_PORT}" \
            ${nmapType} -T"${NMAP_TIMING}" --max-retries "${NMAP_MAX_RETRIES}" \
            --max-rate "${NMAP_MAX_RATE}" --max-scan-delay "$(nmap_delay_arg)" --open \
            $(nmap_output_flags "nmap/Port_${HOST}") "${HOST}" ${DNSSTRING} || rc=$?
        assignPorts "${HOST}"
    else
        printf "${YELLOW}Port Scan is not implemented yet in Remote mode.\n${NC}"
    fi

    echo
    echo
    echo
    return ${rc}
}

scriptScan() {
    local rc=0
    printf -- "${GREEN}---------------------Starting Script Scan-----------------------\n"
    printf "${NC}\n"

    if ! $REMOTE; then
        if [ -z "${commonPorts}" ]; then
            printf "${YELLOW}No ports in port scan.. Skipping!\n"
        else
            nmapProgressBar "nmap/Script_${HOST}.nmap" 2 "${TIMEOUT_NMAP_SCRIPT}" \
                ${nmapType} -T"${NMAP_TIMING}" -sCV -p"${commonPorts}" \
                --max-retries "${NMAP_MAX_RETRIES}" --max-rate "${NMAP_MAX_RATE}" \
                --max-scan-delay "$(nmap_delay_arg)" --open \
                $(nmap_output_flags "nmap/Script_${HOST}") "${HOST}" ${DNSSTRING} || rc=$?
        fi

        if [ -f "nmap/Script_${HOST}.nmap" ] && grep -q "Service Info: OS:" "nmap/Script_${HOST}.nmap"; then
            local serviceOS
            serviceOS="$(sed -n '/Service Info/s/.* \([^;]*\);.*/\1/p' "nmap/Script_${HOST}.nmap" | head -n 1)"
            if [ "${osType}" != "${serviceOS}" ]; then
                osType="${serviceOS}"
                printf "${NC}\n"
                printf "${NC}\n"
                printf "${GREEN}OS Detection modified to: ${osType}\n"
                printf "${NC}\n"
            fi
        fi
    else
        printf "${YELLOW}Script Scan is not supported in Remote mode.\n${NC}"
    fi

    echo
    echo
    echo
    return ${rc}
}

# Discovery only: find open TCP ports over the full range. Service
# identification runs as its own step so a timeout here cannot hide the
# confirmed ports that were recorded before it.
fullScan() {
    local rc=0
    printf -- "${GREEN}---------------------Starting Full Scan------------------------\n"
    printf "${NC}\n"

    if ! $REMOTE; then
        local portSpec="-p-"
        if fastDiscovery "${HOST}"; then
            portSpec="-p${discoveredPorts}"
        fi
        nmapProgressBar "nmap/Full_${HOST}.nmap" 3 "${TIMEOUT_NMAP_FULL}" \
            ${nmapType} ${portSpec} --max-retries "${NMAP_MAX_RETRIES}" \
            --max-rate "${NMAP_MAX_RATE}" --max-scan-delay "$(nmap_delay_arg)" \
            -T"${NMAP_TIMING}" -v --open \
            $(nmap_output_flags "nmap/Full_${HOST}") "${HOST}" ${DNSSTRING} || rc=$?
        assignPorts "${HOST}"

        if [ -z "${allPorts}" ]; then
            PHASE_NOTE["Full"]="no confirmed open ports"
            echo
            printf "${YELLOW}Full scan found no confirmed open TCP ports.\n"
            printf "${NC}\n"
        fi
    else
        printf "${YELLOW}Full Scan is not implemented yet in Remote mode.\n${NC}"
        return 125
    fi

    echo
    echo
    echo
    return ${rc}
}

# Service identification. Runs only on ports that discovery confirmed as
# exactly "open". Uncertain states such as open|filtered stay in the report
# and are not probed.
serviceScan() {
    local rc=0 ports=""
    printf -- "${GREEN}---------------------Starting Service Identification-----------\n"
    printf "${NC}\n"

    if $REMOTE; then
        printf "${YELLOW}Service identification is not supported in Remote mode.\n${NC}"
        return 125
    fi
    if [ "${PHASE_STATUS[Full]:-}" = "skipped" ] && [ -z "${allPorts}" ]; then
        printf "${YELLOW}No discovery result is available. Skipping service identification.\n${NC}"
        PHASE_NOTE["Service"]="discovery did not run"
        return 125
    fi
    if [ -z "${allPorts}" ]; then
        printf "${YELLOW}No confirmed open TCP ports. Nothing to identify.\n${NC}"
        PHASE_NOTE["Service"]="no confirmed open ports"
        return 0
    fi

    if [ -z "${commonPorts}" ]; then
        ports="${allPorts}"
        echo
        printf "${YELLOW}Identifying services on all confirmed ports\n"
        printf "${NC}\n"
    else
        cmpPorts
        if [ -z "${extraPorts}" ]; then
            echo
            printf "${YELLOW}No new ports to identify\n"
            printf "${NC}\n"
            PHASE_NOTE["Service"]="no new ports"
            return 0
        fi
        ports="${extraPorts}"
        echo
        printf "${YELLOW}Identifying services on new ports: $(echo "${ports}" | sed 's/,/, /g')\n"
        printf "${NC}\n"
    fi

    nmapProgressBar "nmap/Full_Extra_${HOST}.nmap" 2 "${TIMEOUT_NMAP_SCRIPT}" \
        ${nmapType} -T"${NMAP_TIMING}" -sCV -p"${ports}" \
        --max-retries "${NMAP_MAX_RETRIES}" --max-rate "${NMAP_MAX_RATE}" \
        --max-scan-delay "$(nmap_delay_arg)" --open \
        $(nmap_output_flags "nmap/Full_Extra_${HOST}") "${HOST}" ${DNSSTRING} || rc=$?
    assignPorts "${HOST}"

    echo
    echo
    echo
    return ${rc}
}

# Discovery only: find open UDP ports.
UDPScan() {
    local rc=0
    printf -- "${GREEN}----------------------Starting UDP Scan------------------------\n"
    printf "${NC}\n"

    if ! $REMOTE; then
        # UDP scanning needs raw sockets: run as root, via sudo, or skip
        # (never block an unattended run on a password prompt).
        if ! resolve_privilege; then
            printf "${YELLOW}UDP scan needs root. Not root and sudo is unavailable or needs a password (autopilot/no TTY). Skipping UDP.${NC}\n"
            printf "${YELLOW}Re-run as root, or run 'sudo -v' first, to include UDP.${NC}\n\n"
            PHASE_NOTE["UDP"]="needs root"
            return 125
        fi

        nmapProgressBar "nmap/UDP_${HOST}.nmap" 3 "${TIMEOUT_NMAP_UDP}" \
            ${SUDO_PREFIX} ${nmapType} -sU --max-retries "${NMAP_MAX_RETRIES}" \
            --max-rate "${NMAP_MAX_RATE}" --open \
            $(nmap_output_flags "nmap/UDP_${HOST}") "${HOST}" ${DNSSTRING} || rc=$?
        assignPorts "${HOST}"

        if [ -z "${udpPorts}" ]; then
            echo
            printf "${YELLOW}No confirmed open UDP ports.\n"
            printf "${NC}\n"
            PHASE_NOTE["UDP"]="no confirmed UDP ports"
        fi
    else
        printf "${YELLOW}UDP Scan is not implemented yet in Remote mode.\n${NC}"
        return 125
    fi

    echo
    echo
    echo
    return ${rc}
}

# Service identification for confirmed UDP ports. Skipped when UDP discovery
# did not run or found nothing confirmed.
udpServiceScan() {
    local rc=0
    printf -- "${GREEN}---------------------Starting UDP Service Identification------\n"
    printf "${NC}\n"

    if $REMOTE; then
        printf "${YELLOW}UDP service identification is not supported in Remote mode.\n${NC}"
        return 125
    fi
    if [ -z "${udpPorts}" ]; then
        if [ "${PHASE_STATUS[UDP]:-}" = "done" ]; then
            printf "${YELLOW}No confirmed open UDP ports. Nothing to identify.\n${NC}"
            PHASE_NOTE["UDP_Service"]="no confirmed UDP ports"
            return 0
        fi
        printf "${YELLOW}UDP discovery did not finish. Skipping UDP service identification.\n${NC}"
        PHASE_NOTE["UDP_Service"]="UDP discovery did not finish"
        return 125
    fi

    # Re-validate the sudo ticket (it may have expired during -sU).
    if ! resolve_privilege; then
        log_warning "Lost root/sudo; skipping UDP service identification"
        PHASE_NOTE["UDP_Service"]="needs root"
        return 125
    fi

    echo
    printf "${YELLOW}Identifying services on UDP ports: $(echo "${udpPorts}" | sed 's/,/, /g')\n"
    printf "${NC}\n"
    local nmap_scripts_dir
    nmap_scripts_dir="$(find_nmap_scripts_dir)"
    if [ -n "$nmap_scripts_dir" ] && [ -f "${nmap_scripts_dir}/vulners.nse" ]; then
        nmapProgressBar "nmap/UDP_Extra_${HOST}.nmap" 2 "${TIMEOUT_NMAP_SCRIPT}" \
            ${SUDO_PREFIX} ${nmapType} -T"${NMAP_TIMING}" -sCVU --script vulners \
            --script-args "mincvss=${NMAP_MIN_CVSS}" -p"${udpPorts}" \
            --max-retries "${NMAP_MAX_RETRIES}" --max-rate "${NMAP_MAX_RATE}" \
            --max-scan-delay "$(nmap_delay_arg)" --open \
            $(nmap_output_flags "nmap/UDP_Extra_${HOST}") "${HOST}" ${DNSSTRING} || rc=$?
    else
        nmapProgressBar "nmap/UDP_Extra_${HOST}.nmap" 2 "${TIMEOUT_NMAP_SCRIPT}" \
            ${SUDO_PREFIX} ${nmapType} -T"${NMAP_TIMING}" -sCVU -p"${udpPorts}" \
            --max-retries "${NMAP_MAX_RETRIES}" --max-rate "${NMAP_MAX_RATE}" \
            --max-scan-delay "$(nmap_delay_arg)" --open \
            $(nmap_output_flags "nmap/UDP_Extra_${HOST}") "${HOST}" ${DNSSTRING} || rc=$?
    fi
    assignPorts "${HOST}"

    echo
    echo
    echo
    return ${rc}
}

vulnsScan() {
    local rc=0
    printf -- "${GREEN}---------------------Starting Vulns Scan-----------------------\n"
    printf "${NC}\n"

    if ! $REMOTE; then
        local portType ports
        if [ -z "${allPorts}" ]; then
            portType="common"
            ports="${commonPorts}"
        else
            portType="all"
            ports="${allPorts}"
        fi

        # An empty -p list is an nmap error, not a scan result.
        if [ -z "${ports}" ]; then
            printf "${YELLOW}No confirmed open TCP ports. Nothing to check.\n${NC}"
            case "${PHASE_STATUS[Port]:-}" in
                error|timeout)
                    PHASE_NOTE["Vulns"]="port discovery did not finish"
                    return 125 ;;
            esac
            PHASE_NOTE["Vulns"]="no confirmed open ports"
            return 0
        fi

        local nmap_scripts_dir
        nmap_scripts_dir="$(find_nmap_scripts_dir)"

        if [ -z "$nmap_scripts_dir" ] || [ ! -f "${nmap_scripts_dir}/vulners.nse" ]; then
            printf "${RED}vulners.nse not found. Install from: https://github.com/vulnersCom/nmap-vulners\n"
            printf "${RED}Skipping CVE scan!\n"
            printf "${NC}\n"
        else
            printf "${YELLOW}Running CVE scan on ${portType} ports\n"
            printf "${NC}\n"
            nmapProgressBar "nmap/CVEs_${HOST}.nmap" 3 "${TIMEOUT_NMAP_VULNS}" \
                ${nmapType} -T"${NMAP_TIMING}" -sV --script vulners \
                --script-args "mincvss=${NMAP_MIN_CVSS}" -p"${ports}" \
                --max-retries "${NMAP_MAX_RETRIES}" --max-rate "${NMAP_MAX_RATE}" \
                --max-scan-delay "$(nmap_delay_arg)" --open \
                $(nmap_output_flags "nmap/CVEs_${HOST}") "${HOST}" ${DNSSTRING} || rc=$?
            echo
        fi

        echo
        printf "${YELLOW}Running Vuln scan on ${portType} ports\n"
        printf "${YELLOW}This may take a while, depending on the number of detected services..\n"
        printf "${NC}\n"
        nmapProgressBar "nmap/Vulns_${HOST}.nmap" 3 "${TIMEOUT_NMAP_VULNS}" \
            ${nmapType} -T"${NMAP_TIMING}" -sV --script vuln -p"${ports}" \
            --max-retries "${NMAP_MAX_RETRIES}" --max-rate "${NMAP_MAX_RATE}" \
            --max-scan-delay "$(nmap_delay_arg)" --open \
            $(nmap_output_flags "nmap/Vulns_${HOST}") "${HOST}" ${DNSSTRING} || rc=$?
    else
        printf "${YELLOW}Vulns Scan is not supported in Remote mode.\n${NC}"
    fi

    echo
    echo
    echo
    return ${rc}
}
