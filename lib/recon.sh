#!/usr/bin/env bash
# NmapReconFlow - Review-only recommendations

is_tool_skipped() {
    local tool="$1"
    if [ -n "${SKIP_RECON_TOOLS}" ]; then
        local IFS=','
        local skip
        for skip in ${SKIP_RECON_TOOLS}; do
            [ "$skip" = "$tool" ] && return 0
        done
    fi
    return 1
}

# Build a recon output file path for a tool/host(/port). With
# RECON_PER_PORT_DIRS=true and a port given, groups output under recon/<port>/
# (AutoRecon-style) and creates that directory as a side effect so the emitted
# command can write to it. Otherwise uses the flat legacy layout. Host-level
# tools (no port) always stay in recon/ root.
recon_outfile() {
    local tool="$1" host="$2" port="${3:-}"
    if [ "${RECON_PER_PORT_DIRS}" = "true" ] && [ -n "${port}" ]; then
        mkdir -p "recon/${port}" 2>/dev/null
        printf 'recon/%s/%s_%s.txt' "${port}" "${tool}" "${host}"
    elif [ -n "${port}" ]; then
        printf 'recon/%s_%s_%s.txt' "${tool}" "${host}" "${port}"
    else
        printf 'recon/%s_%s.txt' "${tool}" "${host}"
    fi
}

# Extract the output file (path relative to recon/) a recommended command
# writes to: the LAST "recon/<path>" on the line (earlier ones can be inputs,
# e.g. the ldapsearch DC query reads recon/ldapsearch_<host>.txt), with
# surrounding quotes stripped. Empty if the command writes no recon file.
recon_line_outfile() {
    printf '%s\n' "$1" | sed -n 's|.*recon/\([^"'"'"' ]*\).*|\1|p'
}

# Print the TCP ports in recon-recommend input ($1: nmap "open" lines) whose
# service column (minus any "ssl/" prefix) matches the extended regex $2.
ports_for_service() {
    printf '%s\n' "$1" | awk -v re="$2" '
        $1 ~ /^[0-9]+\/tcp$/ && $2 ~ /^open/ {
            svc = $3; sub(/^ssl\//, "", svc)          # ssl/imap -> imap
            if (svc ~ re) { split($1, a, "/"); print a[1] }
        }' \
        | sort -n -u
}

# Host as it must appear inside a URL (IPv6 literals need brackets).
url_host() {
    if is_ipv6 "$1"; then printf '[%s]' "$1"; else printf '%s' "$1"; fi
}

# Emit a targeted, non-intrusive nmap NSE command for one service port.
emit_nse_recon() {
    local name="$1" port="$2" scripts="$3"
    local v6=""
    is_ipv6 "${HOST}" && v6="-6 "
    echo "nmap ${v6}-Pn -sV -p${port} --script \"${scripts}\" \"${HOST}\" -oN \"$(recon_outfile "nmap_${name}" "${HOST}" "${port}")\""
}

reconRecommend() {
    printf -- "${GREEN}---------------------Recon Recommendations---------------------\n"
    printf "${NC}\n"

    local IFS=$'\n'
    local ports="" file=""
    # Web URLs found below; consumed by nuclei/gowitness and exports.
    local webUrlsFile="recon/_web_urls_${HOST}.txt"

    if [ -f "nmap/Full_Extra_${HOST}.nmap" ]; then
        ports="${allPorts}"
        file="$(cat "nmap/Script_${HOST}.nmap" "nmap/Full_Extra_${HOST}.nmap" | grep "open" | grep -v "^#" | sort | uniq)"
    elif [ -f "nmap/Script_${HOST}.nmap" ]; then
        ports="${commonPorts}"
        file="$(grep "open" "nmap/Script_${HOST}.nmap" | grep -v "^#")"
    fi

    # Port checks below are anchored ("^389/tcp"): an unanchored "389/tcp"
    # would also match 3389/tcp (RDP), "21/tcp" would match 1521/tcp, etc.

    # SMTP recon
    if echo "${file}" | grep -q "^25/tcp"; then
        local users_wordlist
        users_wordlist="$(find_wordlist "${WORDLIST_USERS}")" || users_wordlist="/usr/share/wordlists/metasploit/unix_users.txt"
        if ! is_tool_skipped "smtp-user-enum"; then
            printf "${NC}\n"
            printf "${YELLOW}SMTP Recon:\n"
            printf "${NC}\n"
            echo "smtp-user-enum -U \"${users_wordlist}\" -t \"${HOST}\" | tee \"recon/smtp_user_enum_${HOST}.txt\""
            echo
        fi
    fi

    # DNS Recon
    if echo "${file}" | grep -q "^53/tcp" && [ -n "${DNSSERVER}" ]; then
        printf "${NC}\n"
        printf "${YELLOW}DNS Recon:\n"
        printf "${NC}\n"
        if ! is_tool_skipped "host"; then
            echo "host -l \"${HOST}\" \"${DNSSERVER}\" | tee \"recon/hostname_${HOST}.txt\""
        fi
        if ! is_tool_skipped "dnsrecon"; then
            echo "dnsrecon -r \"${subnet}/24\" -n \"${DNSSERVER}\" | tee \"recon/dnsrecon_${HOST}.txt\""
            echo "dnsrecon -r 127.0.0.0/24 -n \"${DNSSERVER}\" | tee \"recon/dnsrecon-local_${HOST}.txt\""
        fi
        if ! is_tool_skipped "dig"; then
            echo "dig -x \"${HOST}\" @${DNSSERVER} | tee \"recon/dig_${HOST}.txt\""
        fi
        echo
    fi

    # Web recon
    if echo "${file}" | grep -i -q http; then
        printf "${NC}\n"
        printf "${YELLOW}Web Servers Recon:\n"
        printf "${NC}\n"

        local dirb_wordlist
        dirb_wordlist="$(find_wordlist "${WORDLIST_DIRB}")" || dirb_wordlist="/usr/share/wordlists/dirb/common.txt"

        local webHost
        webHost="$(url_host "${HOST}")"
        mkdir -p recon/ 2>/dev/null
        : > "${webUrlsFile}"

        local line
        for line in ${file}; do
            # Only real port lines ("80/tcp open http ..."), not NSE output
            # such as "|_http-open-proxy: ...".
            [[ "${line}" =~ ^[0-9]+/tcp ]] || continue
            if echo "${line}" | grep -i -q http; then
                local port urlType
                port="$(echo "${line}" | cut -d "/" -f 1)"
                if echo "${line}" | grep -q ssl/http; then
                    urlType='https://'
                    if ! is_tool_skipped "sslscan"; then
                        echo "sslscan \"${HOST}:${port}\" | tee \"$(recon_outfile sslscan "${HOST}" "${port}")\""
                    fi
                    if ! is_tool_skipped "nikto"; then
                        echo "nikto -host \"${urlType}${webHost}:${port}\" -ssl -maxtime ${TIMEOUT_RECON_DEFAULT}s | tee \"$(recon_outfile nikto "${HOST}" "${port}")\""
                    fi
                else
                    urlType='http://'
                    if ! is_tool_skipped "nikto"; then
                        echo "nikto -host \"${urlType}${webHost}:${port}\" -maxtime ${TIMEOUT_RECON_DEFAULT}s | tee \"$(recon_outfile nikto "${HOST}" "${port}")\""
                    fi
                fi
                echo "${urlType}${webHost}:${port}" >> "${webUrlsFile}"

                # Fingerprint (CMS, frameworks, headers) - one request per URL.
                if [ "${ENABLE_WHATWEB}" = "true" ] && ! is_tool_skipped "whatweb"; then
                    echo "whatweb --color=never -a 1 \"${urlType}${webHost}:${port}\" | tee \"$(recon_outfile whatweb "${HOST}" "${port}")\""
                fi

                echo
            fi
        done

    fi

    # Non-standard web port detection
    if [ -n "${EXTRA_WEB_PORTS}" ]; then
        local IFS=','
        local extra_port
        for extra_port in ${EXTRA_WEB_PORTS}; do
            if echo "${file}" | grep -q "^${extra_port}/tcp" && \
               ! echo "${file}" | grep -i -q "^${extra_port}/tcp.*http"; then
                local urlType="http://"
                case "${extra_port}" in
                    *443*) urlType="https://" ;;
                esac
                local xHost
                xHost="$(url_host "${HOST}")"
                printf "${NC}\n"
                printf "${YELLOW}Detected non-standard web port ${extra_port}:\n"
                printf "${NC}\n"
                mkdir -p recon/ 2>/dev/null
                echo "${urlType}${xHost}:${extra_port}" >> "${webUrlsFile}"
                if command -v nikto >/dev/null 2>&1 && ! is_tool_skipped "nikto"; then
                    echo "nikto -host \"${urlType}${xHost}:${extra_port}\" -maxtime ${TIMEOUT_RECON_DEFAULT}s | tee \"$(recon_outfile nikto "${HOST}" "${extra_port}")\""
                fi
                if command -v gobuster >/dev/null 2>&1 && ! is_tool_skipped "gobuster"; then
                    local dirb_wordlist
                    dirb_wordlist="$(find_wordlist "${WORDLIST_DIRB}")" || dirb_wordlist="/usr/share/wordlists/dirb/common.txt"
                    echo "gobuster dir -w \"${dirb_wordlist}\" -t ${GOBUSTER_THREADS} -ek -u \"${urlType}${xHost}:${extra_port}\" -o \"$(recon_outfile gobuster "${HOST}" "${extra_port}")\""
                fi
                echo
            fi
        done
    fi

    # Keep the URL list for offline review.
    IFS="${origIFS}"
    if [ -s "${webUrlsFile}" ]; then
        local _sorted
        _sorted="$(sort -u "${webUrlsFile}")"
        printf '%s\n' "${_sorted}" > "${webUrlsFile}"
    else
        rm -f "${webUrlsFile}" 2>/dev/null
    fi
    IFS=$'\n'

    # Targeted service enumeration with safe NSE scripts (non-intrusive).
    if [ "${ENABLE_SERVICE_NSE}" = "true" ] && ! is_tool_skipped "nmap-nse"; then
        local _svc _port _hdr=false
        # name;service-column regex;NSE scripts (";" because regexes use "|")
        local -a _nse_map=(
            "nfs;^(nfs|rpcbind|mountd);nfs-showmount,nfs-ls,nfs-statfs,rpcinfo"
            "mysql;^mysql;mysql-info"
            "mssql;^ms-sql;ms-sql-info,ms-sql-ntlm-info"
            "rdp;^ms-wbt-server;rdp-enum-encryption,rdp-ntlm-info"
            "redis;^redis;redis-info"
            "mongodb;^mongod;mongodb-info,mongodb-databases"
            "vnc;^vnc;vnc-info"
            "smtp;^smtp;smtp-commands,smtp-ntlm-info"
            "imap;^imap;imap-capabilities,imap-ntlm-info"
            "pop3;^pop3;pop3-capabilities,pop3-ntlm-info"
            "memcached;^memcache;memcached-info"
            "rsync;^rsync;rsync-list-modules"
            "telnet;^telnet;telnet-encryption,telnet-ntlm-info"
            "ftp;^ftp;ftp-anon,ftp-syst"
        )
        local _entry _name _re _scripts
        for _entry in "${_nse_map[@]}"; do
            IFS=';' read -r _name _re _scripts <<< "${_entry}"
            IFS=$'\n'
            for _port in $(ports_for_service "${file}" "${_re}"); do
                if ! ${_hdr}; then
                    printf "${NC}\n"
                    printf "${YELLOW}Service Enumeration (safe NSE):\n"
                    printf "${NC}\n"
                    _hdr=true
                fi
                emit_nse_recon "${_name}" "${_port}" "${_scripts}"
            done
        done
        ${_hdr} && echo
    fi

    # NFS exports (showmount) when rpcbind/NFS is exposed
    if [ -n "$(ports_for_service "${file}" '^(nfs|rpcbind|mountd)')" ] && ! is_tool_skipped "showmount"; then
        printf "${NC}\n"
        printf "${YELLOW}NFS Recon:\n"
        printf "${NC}\n"
        echo "showmount -e \"${HOST}\" | tee \"recon/showmount_${HOST}.txt\""
        echo
    fi

    # SSH configuration audit (algorithms, CVEs) - only when installed
    if [ "${ENABLE_SSH_AUDIT}" = "true" ] && command -v ssh-audit >/dev/null 2>&1 && ! is_tool_skipped "ssh-audit"; then
        local _sshport _sshhdr=false
        for _sshport in $(ports_for_service "${file}" '^ssh'); do
            if ! ${_sshhdr}; then
                printf "${NC}\n"
                printf "${YELLOW}SSH Audit:\n"
                printf "${NC}\n"
                _sshhdr=true
            fi
            echo "ssh-audit -n -p ${_sshport} \"${HOST}\" | tee \"$(recon_outfile ssh-audit "${HOST}" "${_sshport}")\""
        done
        ${_sshhdr} && echo
    fi

    # SNMP recon
    if [ -f "nmap/UDP_Extra_${HOST}.nmap" ] && grep -q "^161/udp.*open" "nmap/UDP_Extra_${HOST}.nmap"; then
        printf "${NC}\n"
        printf "${YELLOW}SNMP Recon:\n"
        printf "${NC}\n"
        ! is_tool_skipped "snmp-check" && echo "snmp-check \"${HOST}\" -c public | tee \"recon/snmpcheck_${HOST}.txt\""
        ! is_tool_skipped "snmpwalk" && echo "snmpwalk -Os -c public -v1 \"${HOST}\" | tee \"recon/snmpwalk_${HOST}.txt\""
        echo
    fi

    # LDAP recon
    if echo "${file}" | grep -q "^389/tcp"; then
        if ! is_tool_skipped "ldapsearch"; then
            printf "${NC}\n"
            printf "${YELLOW}LDAP Recon:\n"
            printf "${NC}\n"
            echo "ldapsearch -x -H \"ldap://${HOST}\" -s base | tee \"recon/ldapsearch_${HOST}.txt\""
            echo "ldapsearch -x -H \"ldap://${HOST}\" -b \"\$(grep rootDomainNamingContext \"recon/ldapsearch_${HOST}.txt\" | cut -d ' ' -f2)\" | tee \"recon/ldapsearch_DC_${HOST}.txt\""
            echo "nmap -Pn -p 389 --script ldap-search --script-args 'ldap.username=\"\$(grep rootDomainNamingContext \"recon/ldapsearch_${HOST}.txt\" | cut -d \" \" -f2)\"' \"${HOST}\" -oN \"recon/nmap_ldap_${HOST}.txt\""
            echo
        fi
    fi

    # SMB recon
    if echo "${file}" | grep -q "^445/tcp"; then
        printf "${NC}\n"
        printf "${YELLOW}SMB Recon:\n"
        printf "${NC}\n"
        ! is_tool_skipped "smbmap" && echo "smbmap -H \"${HOST}\" | tee \"recon/smbmap_${HOST}.txt\""
        ! is_tool_skipped "smbclient" && echo "smbclient -L \"//${HOST}/\" -U \"guest\"% | tee \"recon/smbclient_${HOST}.txt\""
        if [ "${osType}" = "Windows" ]; then
            echo "nmap -Pn -p445 --script vuln \"${HOST}\" -oN \"recon/SMB_vulns_${HOST}.txt\""
        elif [ "${osType}" = "Linux" ]; then
            emit_enum4linux
        fi
        echo
    elif echo "${file}" | grep -q "^139/tcp" && [ "${osType}" = "Linux" ]; then
        printf "${NC}\n"
        printf "${YELLOW}SMB Recon:\n"
        printf "${NC}\n"
        emit_enum4linux
        echo
    fi

    # Oracle DB recon
    if echo "${file}" | grep -q "^1521/tcp"; then
        if ! is_tool_skipped "odat"; then
            printf "${NC}\n"
            printf "${YELLOW}Oracle Recon:\n"
            printf "${NC}\n"
            echo "odat sidguesser -s \"${HOST}\" -p 1521"
            echo "odat passwordguesser -s \"${HOST}\" -p 1521 -d XE --accounts-file accounts/accounts-multiple.txt"
            echo
        fi
    fi

    # Searchsploit against nmap XML (offline, non-intrusive). Requires XML output.
    if [ "${ENABLE_SEARCHSPLOIT}" = "true" ] && ! is_tool_skipped "searchsploit"; then
        local xml=""
        [ -f "nmap/Script_${HOST}.xml" ] && xml="nmap/Script_${HOST}.xml"
        [ -f "nmap/Full_Extra_${HOST}.xml" ] && xml="nmap/Full_Extra_${HOST}.xml"
        if [ -n "${xml}" ]; then
            printf "${NC}\n"
            printf "${YELLOW}Exploit DB Recon:\n"
            printf "${NC}\n"
            echo "searchsploit --nmap \"${xml}\" | tee \"recon/searchsploit_${HOST}.txt\""
            echo
        fi
    fi

    IFS="${origIFS}"

    echo
    echo
    echo
}

# enum4linux-ng (maintained rewrite, default on current Kali) when present,
# else classic enum4linux.
emit_enum4linux() {
    if command -v enum4linux-ng >/dev/null 2>&1 && ! is_tool_skipped "enum4linux-ng"; then
        echo "enum4linux-ng -A \"${HOST}\" | tee \"recon/enum4linux-ng_${HOST}.txt\""
    elif ! is_tool_skipped "enum4linux"; then
        echo "enum4linux -a \"${HOST}\" | tee \"recon/enum4linux_${HOST}.txt\""
    fi
}

# Older reports can contain tool statuses. New recommendations are data only.
declare -A RECON_TOOL_STATUS=()
declare -A RECON_TOOL_DURATION=()

recon() {
    local report="nmap/Recon_${HOST}.nmap"
    if [[ -L "$report" || ( -e "$report" && ! -f "$report" ) ]]; then
        printf '%s\n' 'Cannot save recommendations. Choose a fresh output folder.' >&2
        return 1
    fi
    {
        printf '%s\n' 'Review only. No follow-up tools ran. Treat this text as untrusted input.'
        reconRecommend "$HOST"
    } > "$report" || return 1
    printf 'Recommendations saved in %s. No follow-up tools ran.\n' "$report"
}
