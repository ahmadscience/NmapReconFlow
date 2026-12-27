#!/usr/bin/env bash
# NmapReconFlow - Utility functions

origIFS="${IFS}"

is_valid_scan_type() {
    case "$1" in
        [Nn]etwork|[Pp]ort|[Ss]cript|[Ff]ull|UDP|udp|[Vv]ulns|[Rr]econ|[Aa]ll) return 0 ;;
        *) return 1 ;;
    esac
}

validate_host_safe() {
    [[ "$1" =~ ^[a-zA-Z0-9._:/-]+$ ]]
}

# True for a dotted-quad IPv4 address with every octet in 0-255.
is_ipv4() {
    [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    local o
    for o in "${BASH_REMATCH[@]:1}"; do
        [ $((10#${o})) -le 255 ] || return 1
    done
    return 0
}

# True for a DNS hostname: dot-separated labels of letters/digits/hyphens,
# max 63 chars each, last label starting with a letter (so "10.0.0.999" is
# not a hostname). Single labels (localhost, dc01) and long TLDs (.internal,
# .localdomain) are accepted.
is_hostname() {
    [ "${#1}" -le 253 ] || return 1
    [[ "$1" =~ ^([[:alnum:]]([[:alnum:]-]{0,61}[[:alnum:]])?\.)*[[:alpha:]]([[:alnum:]-]{0,61}[[:alnum:]])?\.?$ ]]
}

# True if the argument is an IPv6 address (at least two colons).
is_ipv6() {
    [[ "$1" =~ ^[0-9a-fA-F:]+:[0-9a-fA-F:]*$ ]] && [[ "$1" == *:*:* ]]
}

# True if the argument is a CIDR range (IPv4 or IPv6).
is_cidr() {
    [[ "$1" == */* ]] && [[ "$1" =~ ^[0-9a-fA-F.:]+/[0-9]{1,3}$ ]]
}

# Expand a CIDR range into individual host IPs, one per line, via nmap -sL.
# The caller checks every address with is_excluded.
expand_cidr() {
    local spec="$1"
    local -a args=(-n -sL)
    if is_ipv6 "${spec%/*}"; then
        args=(-6 -n -sL)
    fi
    ${NMAPPATH:-nmap} "${args[@]}" "${spec}" 2>/dev/null \
        | awk '/Nmap scan report for/{print $NF}'
}

# IPv4 dotted quad -> integer (caller validates with is_ipv4).
_ip2int() {
    local IFS=.
    local -a o
    read -r -a o <<< "$1"
    printf '%d' $(( (10#${o[0]} << 24) + (10#${o[1]} << 16) + (10#${o[2]} << 8) + 10#${o[3]} ))
}

# True if IPv4 address $1 is inside IPv4 CIDR $2 (e.g. 10.0.0.0/8).
ip_in_cidr() {
    local ip="$1" net="${2%/*}" bits="${2#*/}"
    is_ipv4 "${ip}" && is_ipv4 "${net}" || return 1
    [[ "${bits}" =~ ^[0-9]+$ ]] && [ "${bits}" -le 32 ] || return 1
    [ "${bits}" -eq 0 ] && return 0
    local mask=$(( (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF ))
    [ $(( $(_ip2int "${ip}") & mask )) -eq $(( $(_ip2int "${net}") & mask )) ]
}

# Print an IPv6 address as 32 lowercase hex digits, so different spellings of
# one address compare equal. Returns 1 when it is not a valid address.
_ip6_hex() {
    local addr="${1,,}" left right="" group out="" missing=0 i
    local -a head=() tail=()
    is_ipv6 "${addr}" || return 1
    left="${addr}"
    if [[ "${addr}" == *::* ]]; then
        left="${addr%%::*}"
        right="${addr#*::}"
        [[ "${right}" == *::* ]] && return 1
    fi
    IFS=: read -r -a head <<< "${left}"
    IFS=: read -r -a tail <<< "${right}"
    missing=$((8 - ${#head[@]} - ${#tail[@]}))
    if [[ "${addr}" == *::* ]]; then
        [ "${missing}" -ge 1 ] || return 1
    else
        [ "${missing}" -eq 0 ] || return 1
    fi
    for ((i = 0; i < missing; i++)); do head+=(0); done
    for group in "${head[@]}" "${tail[@]}"; do
        [[ "${group}" =~ ^[0-9a-f]{1,4}$ ]] || return 1
        printf -v group '%04x' "0x${group}"
        out+="${group}"
    done
    printf '%s' "${out}"
}

# True if hex address $1 shares its first $3 bits with hex address $2.
_ip6_prefix_match() {
    local full=$(($3 / 4)) rest=$(($3 % 4)) shift_by
    [ "${1:0:full}" = "${2:0:full}" ] || return 1
    [ "${rest}" -eq 0 ] && return 0
    shift_by=$((4 - rest))
    [ $((16#${1:full:1} >> shift_by)) -eq $((16#${2:full:1} >> shift_by)) ]
}

# Every address the system resolver gives for a hostname, one per line. This
# is the resolver nmap uses, so /etc/hosts entries count. The configured DNS
# server is asked too, because its answer can differ.
resolve_addresses() {
    local name="$1"
    {
        if command -v perl >/dev/null 2>&1; then
            perl -MSocket=:addrinfo,SOCK_STREAM -e 'alarm 15;
                my ($err, @found) = getaddrinfo($ARGV[0], "", {socktype => SOCK_STREAM});
                for (@found) { my ($e, $ip) = getnameinfo($_->{addr}, NI_NUMERICHOST, NIx_NOSERV); print "$ip\n" unless $e; }' \
                "${name}" 2>/dev/null
        elif command -v getent >/dev/null 2>&1; then
            getent ahosts "${name}" 2>/dev/null | awk '{print $1}'
        fi
        resolve_hostname "${name}" "${DNSSERVER:-}"
        echo
    } | sed 's/%.*//' | awk 'NF && !seen[$0]++'
}

# Exclusions, parsed once per EXCLUDE_FILE.
declare -A EXCLUDE_NAMES=()
declare -a EXCLUDE_HOSTNAMES=() EXCLUDE_NET4=() EXCLUDE_MASK4=() EXCLUDE_HEX6=() EXCLUDE_BITS6=() EXCLUDE_ADDRESSES=()
EXCLUDE_LOADED=""

# Add one validated IP address or CIDR range to the exclusion tables.
_exclude_add_address() {
    local entry="$1" net bits hex mask
    net="${entry%/*}"
    if is_ipv4 "${net}"; then
        bits=32; [[ "${entry}" == */* ]] && bits="$((10#${entry#*/}))"
        mask=$(( (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF ))
        EXCLUDE_NET4+=("$(( $(_ip2int "${net}") & mask ))")
        EXCLUDE_MASK4+=("${mask}")
    else
        bits=128; [[ "${entry}" == */* ]] && bits="$((10#${entry#*/}))"
        hex="$(_ip6_hex "${net}")" || return 1
        EXCLUDE_HEX6+=("${hex}")
        EXCLUDE_BITS6+=("${bits}")
    fi
    EXCLUDE_ADDRESSES+=("${entry}")
}

# Read EXCLUDE_FILE: IPs, CIDR ranges and hostnames separated by newlines,
# commas or spaces, with '#' comments. Returns 1 and explains the first entry
# it cannot enforce. An ignored exclusion would be scanned, so never skip one.
load_exclusions() {
    local entry reason bad=false
    EXCLUDE_NAMES=() EXCLUDE_HOSTNAMES=() EXCLUDE_ADDRESSES=()
    EXCLUDE_NET4=() EXCLUDE_MASK4=() EXCLUDE_HEX6=() EXCLUDE_BITS6=()
    EXCLUDE_LOADED=""
    [ -n "${EXCLUDE_FILE:-}" ] || return 0
    [ -r "${EXCLUDE_FILE}" ] || return 1
    while IFS= read -r entry; do
        entry="$(target_normalize_entry "${entry}")"
        reason="$(target_reject_reason "${entry}" "list")"
        if [ -z "${reason}" ]; then
            case "$(target_kind "${entry}")" in
                hostname)
                    entry="${entry%.}"
                    EXCLUDE_HOSTNAMES+=("${entry}") ;;
                *) _exclude_add_address "${entry}" || reason='Not a valid IPv6 address.' ;;
            esac
            EXCLUDE_NAMES["${entry,,}"]=1
        fi
        if [ -n "${reason}" ]; then
            printf 'Unsupported exclusion entry: %s (%s)\n' "${entry}" "${reason}" >&2
            bad=true
        fi
    done < <(split_target_entries < "${EXCLUDE_FILE}")
    ${bad} && return 1
    EXCLUDE_LOADED="${EXCLUDE_FILE}"
    return 0
}

# Also exclude the current addresses of excluded hostnames. Uses DNS, so this
# runs only before a real scan and never for --dry-run.
resolve_exclusions() {
    local name address found
    for name in "${EXCLUDE_HOSTNAMES[@]}"; do
        found=false
        while IFS= read -r address; do
            is_ipv4 "${address}" || is_ipv6 "${address}" || continue
            _exclude_add_address "${address}" && found=true
        done < <(resolve_addresses "${name}")
        ${found} || log_warning "Excluded name ${name} has no address now. It is excluded by name only."
    done
    return 0
}

# True if target $1 is excluded: the same name, the same address in any
# spelling, or an address inside an excluded IPv4 or IPv6 range. An unreadable
# or invalid list counts as excluded, so a mistake never widens the scope.
is_excluded() {
    local target="${1%.}" value hex i
    [ -n "${EXCLUDE_FILE:-}" ] || return 1
    if [ "${EXCLUDE_LOADED}" != "${EXCLUDE_FILE}" ]; then
        load_exclusions || return 0
    fi
    [ -n "${EXCLUDE_NAMES[${target,,}]:-}" ] && return 0
    if is_ipv4 "${target}"; then
        local -a octets=()
        IFS=. read -r -a octets <<< "${target}"
        value=$(( (10#${octets[0]} << 24) + (10#${octets[1]} << 16) + (10#${octets[2]} << 8) + 10#${octets[3]} ))
        for i in "${!EXCLUDE_NET4[@]}"; do
            [ $((value & EXCLUDE_MASK4[i])) -eq "${EXCLUDE_NET4[i]}" ] && return 0
        done
    elif [ "${#EXCLUDE_HEX6[@]}" -gt 0 ] && is_ipv6 "${target}"; then
        hex="$(_ip6_hex "${target}")" || return 1
        for i in "${!EXCLUDE_HEX6[@]}"; do
            _ip6_prefix_match "${hex}" "${EXCLUDE_HEX6[i]}" "${EXCLUDE_BITS6[i]}" && return 0
        done
    fi
    return 1
}

# Print the excluded address that hostname $1 resolves to. Returns 1 when
# there is none or when $1 is already an address.
excluded_address_of() {
    local address
    [ -n "${EXCLUDE_FILE:-}" ] || return 1
    { is_ipv4 "$1" || is_ipv6 "$1"; } && return 1
    while IFS= read -r address; do
        if is_excluded "${address}"; then
            printf '%s' "${address}"
            return 0
        fi
    done < <(resolve_addresses "$1")
    return 1
}

# Save the excluded addresses of one IP family (4 or 6) for nmap's own
# --excludefile, so nmap itself refuses them too (for example in a /24 sweep).
write_nmap_excludes() {
    local file="$1" family="$2" entry
    {
        for entry in "${EXCLUDE_ADDRESSES[@]}"; do
            if is_ipv4 "${entry%/*}"; then
                [ "${family}" = 4 ] && printf '%s\n' "${entry}"
            else
                [ "${family}" = 6 ] && printf '%s\n' "${entry}"
            fi
        done
        :
    } > "${file}"
}

# Test whether the host is pingable, return $nmapType and $ttl
checkPing() {
    local host="$1"
    local pingTest
    local pingCmd="ping"
    # macOS ping is IPv4-only; IPv6 needs ping6 there.
    if is_ipv6 "${host}" && ${IS_MACOS:-false} && command -v ping6 >/dev/null 2>&1; then
        pingCmd="ping6"
    fi
    if [ "${pingCmd}" = "ping6" ]; then
        # BSD ping6 has no per-reply timeout flag; bound it externally.
        pingTest="$(run_with_timeout 3 ping6 ping6 -c 1 "$host" 2>/dev/null | grep -i -E 'ttl|hlim')"
    else
        pingTest="$(ping -c 1 -${PING_TIMEOUT_FLAG} 1 "$host" 2>/dev/null | grep -i ttl)"
    fi
    if [ -z "${pingTest}" ]; then
        echo "${NMAPPATH} -Pn"
    else
        echo "${NMAPPATH}"
        local ttl
        ttl="$(echo "${pingTest}" | grep -oE '([Tt][Tt][Ll]|hlim)=[0-9]+' | head -1 | cut -d= -f2)"
        echo "${ttl}"
    fi
}

checkOS() {
    case "$1" in
        25[456]) echo "OpenBSD/Cisco/Oracle" ;;
        12[78])  echo "Windows" ;;
        6[34])   echo "Linux" ;;
        *)       echo "Unknown OS!" ;;
    esac
}

# Print the sorted, de-duplicated, comma-joined CONFIRMED open port numbers
# found in the given nmap -oN files (missing files are ignored).
# A compound state such as "open|filtered" is not confirmed: it is reported
# as uncertain but must not be probed as if it were open.
_ports_from_files() {
    local -a files=()
    local f
    for f in "$@"; do
        [ -f "$f" ] && files+=("$f")
    done
    [ ${#files[@]} -eq 0 ] && return 0
    awk '$1 ~ /^[0-9]+\/(tcp|udp)$/ && $2 == "open" {split($1, a, "/"); print a[1]}' "${files[@]}" \
        | sort -n -u | paste -sd, -
}

# Keep found ports consistent across the script. Lists are de-duplicated:
# nmap warns about (and some NSE scripts misbehave on) repeated ports.
assignPorts() {
    local host="$1"

    if [ -f "nmap/Port_${host}.nmap" ]; then
        commonPorts="$(_ports_from_files "nmap/Port_${host}.nmap")"
    fi

    if [ -f "nmap/Full_${host}.nmap" ]; then
        allPorts="$(_ports_from_files "nmap/Port_${host}.nmap" "nmap/Full_${host}.nmap")"
    fi

    if [ -f "nmap/UDP_${host}.nmap" ]; then
        udpPorts="$(_ports_from_files "nmap/UDP_${host}.nmap")"
    fi
}

cmpPorts() {
    local -A common_set=()
    local IFS=','
    local p
    for p in ${commonPorts}; do
        common_set["$p"]=1
    done
    local result=""
    for p in ${allPorts}; do
        if [ -z "${common_set[$p]:-}" ]; then
            [ -n "$result" ] && result+=","
            result+="$p"
        fi
    done
    extraPorts="$result"
}

header() {
    echo
    printf "${BOLD}${GREEN}"
    printf "  _   _                       ____                      _____ _\n"
    printf " | \\ | |_ __ ___   __ _ _ __ |  _ \\ ___  ___ ___  _ __|  ___| | _____      __\n"
    printf " |  \\| | '_ \` _ \\ / _\` | '_ \\| |_) / _ \\/ __/ _ \\| '_ \\ |_  | |/ _ \\ \\ /\\ / /\n"
    printf " | |\\  | | | | | | (_| | |_) |  _ <  __/ (_| (_) | | | |  _| | | (_) \\ V  V /\n"
    printf " |_| \\_|_| |_| |_|\\__,_| .__/|_| \\_\\___|\\___\\___/|_| |_|_|   |_|\\___/ \\_/\\_/\n"
    printf "                       |_|                                     v${NMAPRF_VERSION}\n"
    printf "${NC}\n"

    if [[ "${TYPE}" =~ ^[Aa]ll$ ]]; then
        printf "${YELLOW}Running all scans on ${NC}${HOST}"
    else
        printf "${YELLOW}Running a ${TYPE} scan on ${NC}${HOST}"
    fi

    if ! is_ipv4 "${HOST}" && ! is_ipv6 "${HOST}" && is_hostname "${HOST}"; then
        urlIP="$(resolve_hostname "${HOST}" "${DNSSERVER}")"
        if [ -n "${urlIP}" ]; then
            printf "${YELLOW} with IP ${NC}${urlIP}\n\n"
        else
            printf ".. ${RED}Could not resolve IP of ${NC}${HOST}\n\n"
        fi
    else
        printf "\n"
    fi

    if $REMOTE; then
        printf "${YELLOW}Running in Remote mode! Some scans will be limited.\n"
    fi

    if $AUTOPILOT; then
        printf "${GREEN}Autopilot mode enabled. All scans will run unattended.\n"
    fi
    if declare -F control_active >/dev/null 2>&1 && control_active; then
        printf "${GREEN}Live controls: p pause · c continue · 1 slow · 2 normal · 3 fast · ? help · q stop${NC}\n"
    fi
    if declare -F control_speed_label >/dev/null 2>&1; then
        printf "${NC}Speed: %s. A change applies at the next scan step.\n" "$(control_speed_label)"
    fi

    # /24 used by the Network scan and dnsrecon; from the resolved IP when
    # the target is a hostname.
    if is_ipv4 "${urlIP:-$HOST}"; then
        subnet="$(echo "${urlIP:-$HOST}" | cut -d "." -f 1,2,3).0"
    fi

    kernel="$(uname -s)"
    checkPingResult="$(checkPing "${urlIP:-$HOST}")"
    nmapType="$(echo "${checkPingResult}" | head -n 1)"

    # IPv6 targets need nmap's -6 flag
    if is_ipv6 "${urlIP:-$HOST}"; then
        nmapType="${nmapType} -6"
        printf "${GREEN}IPv6 target detected; enabling nmap -6${NC}\n"
    fi

    if [ -n "${EXCLUDE_FILE:-}" ]; then
        local family=4
        is_ipv6 "${urlIP:-$HOST}" && family=6
        write_nmap_excludes ".nmapReconFlow.exclude" "${family}" || \
            cleanup_and_exit 1 "Cannot save the exclusion list"
        nmapType="${nmapType} --excludefile .nmapReconFlow.exclude"
    fi

    if [[ "${nmapType}" == *" -Pn"* ]]; then
        pingable=false
        printf "${NC}\n"
        printf "${YELLOW}No ping detected.. Will not use ping scans!\n"
        printf "${NC}\n"
    else
        pingable=true
    fi

    ttl="$(echo "${checkPingResult}" | tail -n 1)"
    if [ "${ttl}" != "nmap -Pn" ] && [ "${ttl}" != "${NMAPPATH} -Pn" ]; then
        osType="$(checkOS "${ttl}")"
        printf "${NC}\n"
        printf "${GREEN}Host is likely running ${osType}\n"
    fi

    echo
    echo
}

footer() {
    printf -- "${GREEN}---------------------Finished all scans------------------------\n"
    printf "${NC}\n\n"

    local elapsedEnd
    elapsedEnd="$(date +%s)"
    local elapsedSeconds=$((elapsedEnd - elapsedStart))

    if [ ${elapsedSeconds} -gt 3600 ]; then
        local hours=$((elapsedSeconds / 3600))
        local minutes=$(((elapsedSeconds % 3600) / 60))
        local seconds=$(((elapsedSeconds % 3600) % 60))
        printf "${YELLOW}Completed in ${hours} hour(s), ${minutes} minute(s) and ${seconds} second(s)\n"
    elif [ ${elapsedSeconds} -gt 60 ]; then
        local minutes=$(((elapsedSeconds % 3600) / 60))
        local seconds=$(((elapsedSeconds % 3600) % 60))
        printf "${YELLOW}Completed in ${minutes} minute(s) and ${seconds} second(s)\n"
    else
        printf "${YELLOW}Completed in ${elapsedSeconds} seconds\n"
    fi
    printf "${NC}\n"
}
