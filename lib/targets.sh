#!/usr/bin/env bash
# NmapReconFlow - Target list parsing, validation and preview
#
# One parser for -H and -f. Entries can be separated by newlines, commas or
# spaces. A '#' starts a comment. Each entry is checked offline: no DNS
# lookup and no network traffic. CIDR ranges are expanded with nmap -sL only
# when the caller asks for it (never in --dry-run).

# Trim leading and trailing whitespace.
target_trim() {
    local value="$1"
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    printf '%s' "$value"
}

# Split text on stdin into entries, one per line.
split_target_entries() {
    local line part
    local -a parts=()
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%%#*}"
        line="${line//$'\r'/}"
        line="${line//,/ }"
        line="${line//$'\t'/ }"
        parts=()
        read -r -a parts <<< "$line"
        [ "${#parts[@]}" -eq 0 ] && continue
        for part in "${parts[@]}"; do
            part="$(target_trim "$part")"
            [ -n "$part" ] && printf '%s\n' "$part"
        done
    done
}

# Remove square brackets around a whole IPv6 address. Brackets with a port are
# rejected later by target_reject_reason.
target_normalize_entry() {
    local entry="$1" inner
    if [[ "$entry" =~ ^\[([0-9a-fA-F:]+)\]$ ]]; then
        inner="${BASH_REMATCH[1]}"
        if is_ipv6 "$inner"; then
            printf '%s' "$inner"
            return 0
        fi
    fi
    printf '%s' "$entry"
}

# True for a CIDR whose address family matches its prefix length.
_target_cidr_valid() {
    local entry="$1" net bits
    [[ "$entry" == */* ]] || return 1
    net="${entry%/*}"
    bits="${entry#*/}"
    [[ "$bits" =~ ^[0-9]{1,3}$ ]] || return 1
    if is_ipv4 "$net"; then
        [ "$((10#${bits}))" -le 32 ]
    elif is_ipv6 "$net"; then
        [ "$((10#${bits}))" -le 128 ]
    else
        return 1
    fi
}

# Print a plain-language reason when the entry is not a supported target.
# Prints nothing when the entry is valid.
#   $2 = context: "-H" for a single host argument, "list" for a target file.
target_reject_reason() {
    local entry context="${2:-list}"
    local lower net bits
    entry="$(target_normalize_entry "$1")"
    lower="${entry,,}"

    case "$lower" in
        http://*|https://*|ftp://*|www.*)
            printf '%s' 'Remove the http:// or https:// prefix and the path. Use only the host name.'
            return 0 ;;
    esac
    case "$entry" in
        *'<'*|*'>'*|*'|'*|*';'*|*'&'*|*'$'*|*'`'*|*"'"*|*'"'*|*'\\'*)
            printf '%s' 'Unsupported characters. Use letters, digits, dots, hyphens, colons or a slash.'
            return 0 ;;
    esac
    case "$entry" in
        *'*'*|*'?'*)
            printf '%s' 'Wildcards are not supported. Use a CIDR range or a file of targets.'
            return 0 ;;
        *'@'*)
            printf '%s' 'Use the host only, not user@host.'
            return 0 ;;
    esac
    if [[ "$entry" =~ ^\[.*\](:[0-9]+)?$ ]]; then
        printf '%s' 'Remove the square brackets and any port. Use the address on its own.'
        return 0
    fi
    if [ "$context" = "-H" ] && [ -f "$entry" ] && \
       { [[ "$entry" == */* ]] || [[ "$entry" == .* ]] || [[ "$entry" == ~* ]] || \
         [[ "$entry" == *.txt || "$entry" == *.lst || "$entry" == *.list ]]; }; then
        printf 'That is a file. Use -f %s for a list of targets.' "$entry"
        return 0
    fi
    if [[ "$entry" == */* ]]; then
        if _target_cidr_valid "$entry"; then
            return 0
        fi
        net="${entry%/*}"
        bits="${entry#*/}"
        if [[ "$bits" =~ ^[0-9]{1,3}$ ]] && { is_ipv4 "$net" || is_ipv6 "$net"; }; then
            if is_ipv6 "$net"; then
                printf 'The range size is not valid. Use a number from 0 to 128 after the slash.'
            else
                printf 'The range size is not valid. Use a number from 0 to 32 after the slash.'
            fi
        else
            printf '%s' 'A path or slash is not a target. For a range use 10.0.0.0/24.'
        fi
        return 0
    fi
    if [[ "$entry" == *:* ]]; then
        if is_ipv6 "$entry"; then
            return 0
        elif [[ "$entry" =~ ^[^:]+:[0-9]+$ ]]; then
            printf '%s' 'Do not add a port. Use only the host; ports come from the scan.'
        else
            printf '%s' 'Unsupported colon use. An IPv6 address needs at least two colons. Do not add a port.'
        fi
        return 0
    fi

    if is_ipv4 "$entry" || is_ipv6 "$entry" || is_hostname "$entry"; then
        return 0
    fi

    if [ "${#entry}" -gt 253 ]; then
        printf '%s' 'That entry is too long. Check the address or use a file of targets.'
    elif [[ "$entry" =~ ^[0-9.]+$ ]] && [[ "$entry" == *.*.*.* ]]; then
        printf '%s' 'Not a valid IPv4 address. Each of the four numbers must be 0-255.'
    elif ! validate_host_safe "$entry"; then
        printf '%s' 'Unsupported characters. Use letters, digits, dots, hyphens, colons or a slash.'
    else
        printf '%s' 'Not an IP address, host name or range. Examples: 10.10.10.5, example.com, 10.0.0.0/24.'
    fi
    return 0
}

# Print the kind of a valid target: ipv4, ipv6, hostname or cidr.
target_kind() {
    local entry="$1"
    if _target_cidr_valid "$entry"; then
        printf 'cidr'
    elif is_ipv4 "$entry"; then
        printf 'ipv4'
    elif is_ipv6 "$entry"; then
        printf 'ipv6'
    else
        printf 'hostname'
    fi
}

# Case-insensitive key for duplicate detection.
target_key() {
    printf '%s' "${1,,}"
}

# Parse the entries in the global TL_INPUT array.
#   $1 = true to expand CIDR ranges with nmap -sL -n, false to keep them.
#   $2 = label for warnings (file path or "command line").
# Sets:
#   TL_ACCEPTED  entries accepted as typed (ranges are one entry)
#   TL_TARGETS   individual addresses to scan (ranges expanded)
#   TL_REJECTED  "entry|reason"
#   TL_DUPLICATES "entry"
#   TL_EXCLUDED  "address"
#   TL_RANGES    "entry|addresses|excluded|duplicates"
# Returns 0 when at least one address is ready to scan.
parse_target_list() {
    local expand="${1:-false}" label="${2:-list}"
    local entry normalized reason kind key ip count excluded_count duplicate_count
    TL_ACCEPTED=()
    TL_TARGETS=()
    TL_REJECTED=()
    TL_DUPLICATES=()
    TL_EXCLUDED=()
    TL_RANGES=()
    TL_INPUT_COUNT=0
    declare -gA TL_KIND_COUNT=([ipv4]=0 [ipv6]=0 [hostname]=0 [cidr]=0)
    local -A seen=()

    [ "${#TL_INPUT[@]}" -eq 0 ] && return 1
    for entry in "${TL_INPUT[@]}"; do
        entry="$(target_trim "$entry")"
        [ -z "$entry" ] && continue
        TL_INPUT_COUNT=$((TL_INPUT_COUNT + 1))
        normalized="$(target_normalize_entry "$entry")"
        reason="$(target_reject_reason "$normalized" "$label")"
        if [ -n "$reason" ]; then
            TL_REJECTED+=("${entry}|${reason}")
            printf 'Skipping invalid target: %s (%s)\n' "$entry" "$reason" >&2
            continue
        fi
        if is_excluded "$normalized"; then
            TL_EXCLUDED+=("$normalized")
            printf 'Skipping excluded target: %s\n' "$normalized" >&2
            continue
        fi
        kind="$(target_kind "$normalized")"
        key="$(target_key "$normalized")"
        if [ -n "${seen[$key]:-}" ]; then
            TL_DUPLICATES+=("$normalized")
            continue
        fi
        seen["$key"]=1

        if [ "$kind" = "cidr" ] && [ "$expand" = "true" ]; then
            if [ "${REMOTE:-false}" = "true" ]; then
                TL_REJECTED+=("${normalized}|Range expansion needs nmap, which is unavailable in Remote mode.")
                printf 'Skipping invalid target: %s (range needs nmap; remote mode)\n' "$normalized" >&2
                continue
            fi
            count=0
            excluded_count=0
            duplicate_count=0
            while IFS= read -r ip; do
                ip="$(target_trim "$ip")"
                [ -z "$ip" ] && continue
                if is_excluded "$ip"; then
                    excluded_count=$((excluded_count + 1))
                    TL_EXCLUDED+=("$ip")
                    continue
                fi
                key="$(target_key "$ip")"
                if [ -n "${seen[$key]:-}" ]; then
                    duplicate_count=$((duplicate_count + 1))
                    TL_DUPLICATES+=("$ip")
                    continue
                fi
                seen["$key"]=1
                TL_TARGETS+=("$ip")
                count=$((count + 1))
            done < <(expand_cidr "$normalized" 2>/dev/null)
            if [ "$count" -eq 0 ] && [ "$excluded_count" -eq 0 ] && [ "$duplicate_count" -eq 0 ]; then
                TL_REJECTED+=("${normalized}|Could not expand this range. Check nmap and the range.")
                printf 'Skipping invalid target: %s (could not expand the range)\n' "$normalized" >&2
                continue
            fi
            TL_ACCEPTED+=("$normalized")
            TL_KIND_COUNT[cidr]=$((TL_KIND_COUNT[cidr] + 1))
            TL_RANGES+=("${normalized}|${count}|${excluded_count}|${duplicate_count}")
            continue
        fi

        TL_ACCEPTED+=("$normalized")
        TL_KIND_COUNT["$kind"]=$((TL_KIND_COUNT["$kind"] + 1))
        TL_TARGETS+=("$normalized")
    done

    [ "${#TL_TARGETS[@]}" -gt 0 ]
}

# Ask the user before a list run. Reads one answer from stdin.
# The default is yes, because the user already gave a scan command.
target_ask_continue() {
    local count="${1:-0}" answer
    if [ "$count" -eq 1 ]; then
        printf 'Continue with 1 target? [Y/n] '
    else
        printf 'Continue with %s targets? [Y/n] ' "$count"
    fi
    IFS= read -r answer || return 1
    case "${answer:-y}" in
        [Nn]*) return 1 ;;
    esac
    return 0
}

# Print the accepted, rejected, duplicate and excluded entries.
#   $1 = source label   $2 = true to ask before continuing
print_target_preview() {
    local source="$1" confirm="${2:-false}"
    local shown=0 total=$(( ${#TL_ACCEPTED[@]} + ${#TL_REJECTED[@]} + ${#TL_EXCLUDED[@]} + ${#TL_DUPLICATES[@]} ))
    local entry count excluded duplicates range

    printf '\nTarget list: %s\n' "$source"
    printf '  Entries read: %d\n' "${TL_INPUT_COUNT:-0}"
    printf '  Accepted: %d (%d IPv4, %d IPv6, %d names, %d ranges)\n' \
        "${#TL_ACCEPTED[@]}" "${TL_KIND_COUNT[ipv4]:-0}" "${TL_KIND_COUNT[ipv6]:-0}" \
        "${TL_KIND_COUNT[hostname]:-0}" "${TL_KIND_COUNT[cidr]:-0}"
    printf '  Addresses to scan: %d\n' "${#TL_TARGETS[@]}"
    printf '  Rejected: %d   Duplicates removed: %d   Excluded by you: %d\n' \
        "${#TL_REJECTED[@]}" "${#TL_DUPLICATES[@]}" "${#TL_EXCLUDED[@]}"

    if [ "${#TL_ACCEPTED[@]}" -gt 0 ]; then
        printf '  Accepted entries:\n'
        for entry in "${TL_ACCEPTED[@]}"; do
            shown=$((shown + 1))
            [ "$shown" -le 20 ] || break
            printf '    - %s\n' "$entry"
        done
        if [ "${#TL_ACCEPTED[@]}" -gt 20 ]; then
            printf '    ... and %d more\n' "$(( ${#TL_ACCEPTED[@]} - 20 ))"
        fi
    fi
    if [ "${#TL_RANGES[@]}" -gt 0 ]; then
        for range in "${TL_RANGES[@]}"; do
            IFS='|' read -r entry count excluded duplicates <<< "$range"
            printf '    - %s: %d address(es)' "$entry" "$count"
            [ "$excluded" -gt 0 ] && printf ', %d excluded' "$excluded"
            [ "$duplicates" -gt 0 ] && printf ', %d duplicate' "$duplicates"
            printf '\n'
        done
    fi
    if [ "${#TL_REJECTED[@]}" -gt 0 ]; then
        printf '  Rejected entries:\n'
        shown=0
        for entry in "${TL_REJECTED[@]}"; do
            shown=$((shown + 1))
            [ "$shown" -le 20 ] || break
            printf '    - %s: %s\n' "${entry%%|*}" "${entry#*|}"
        done
        if [ "${#TL_REJECTED[@]}" -gt 20 ]; then
            printf '    ... and %d more\n' "$(( ${#TL_REJECTED[@]} - 20 ))"
        fi
    fi
    if [ "${#TL_DUPLICATES[@]}" -gt 0 ]; then
        printf '  Duplicates ignored: %s' "${TL_DUPLICATES[0]}"
        if [ "${#TL_DUPLICATES[@]}" -gt 1 ]; then
            printf ', %s' "${TL_DUPLICATES[1]}"
        fi
        if [ "${#TL_DUPLICATES[@]}" -gt 2 ]; then
            printf ', ... (%d total)' "${#TL_DUPLICATES[@]}"
        fi
        printf '\n'
    fi
    if [ "${#TL_EXCLUDED[@]}" -gt 0 ]; then
        printf '  Excluded by your exclude file: %s' "${TL_EXCLUDED[0]}"
        if [ "${#TL_EXCLUDED[@]}" -gt 1 ]; then
            printf ', %s' "${TL_EXCLUDED[1]}"
        fi
        if [ "${#TL_EXCLUDED[@]}" -gt 2 ]; then
            printf ', ... (%d total)' "${#TL_EXCLUDED[@]}"
        fi
        printf '\n'
    fi
    [ "$total" -eq 0 ] && printf '  No usable entries were found.\n'
    if [ "${#TL_TARGETS[@]}" -gt 256 ]; then
        printf '  This is a large list. The run can take a long time.\n'
    fi
    printf '%s\n' '  Only scan systems you own or have written permission to test.'

    if [ "$confirm" = "true" ]; then
        printf '\n'
        target_ask_continue "${#TL_TARGETS[@]}" || return 1
    elif [ "${AUTOPILOT:-false}" = "true" ]; then
        printf '  Autopilot: continuing without a question.\n'
    elif [ ! -t 0 ]; then
        printf '  No terminal to ask: continuing. Use -a to make this explicit.\n'
    fi
    return 0
}

# Offline summary for --dry-run: no DNS, no range expansion, no files.
#   $1 = a single -H value (may be a list)   $2 = target file or empty
dry_run_target_summary() {
    local host_value="$1" list_file="$2"
    local entry
    TL_INPUT=()
    if [ -n "$list_file" ]; then
        if [ ! -f "$list_file" ] || [ ! -r "$list_file" ]; then
            printf 'Cannot read target list: %s\n' "$list_file" >&2
            return 2
        fi
        while IFS= read -r entry; do
            [ -n "$entry" ] && TL_INPUT+=("$entry")
        done < <(split_target_entries < "$list_file")
    elif [ -n "$host_value" ]; then
        while IFS= read -r entry; do
            [ -n "$entry" ] && TL_INPUT+=("$entry")
        done < <(printf '%s\n' "$host_value" | split_target_entries)
    fi

    parse_target_list false "preview" >/dev/null 2>&1
    printf 'Target check (offline): %d accepted, %d rejected, %d duplicate(s), %d excluded\n' \
        "${#TL_ACCEPTED[@]}" "${#TL_REJECTED[@]}" "${#TL_DUPLICATES[@]}" "${#TL_EXCLUDED[@]}"
    for entry in "${TL_REJECTED[@]}"; do
        printf '  Rejected: %s (%s)\n' "${entry%%|*}" "${entry#*|}"
    done
    printf 'Format only: names are not resolved and ranges are not expanded.\n'
    [ "${#TL_TARGETS[@]}" -gt 0 ]
}
