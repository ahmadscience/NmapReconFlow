#!/usr/bin/env bash
# Tests for lib/targets.sh

# --- split_target_entries: mixtures, comments, whitespace ---
assert_eq $'10.0.0.1\n10.0.0.2\n10.0.0.3' \
    "$(printf '10.0.0.1, 10.0.0.2\n# comment\n10.0.0.3\n' | split_target_entries)" \
    "split_target_entries: commas, newlines and comments"
assert_eq $'example.com\n10.0.0.0/24' \
    "$(printf ' example.com ,\n 10.0.0.0/24 \n' | split_target_entries)" \
    "split_target_entries: trims entries"
assert_eq "" "$(printf '# only a comment\n\n   \n' | split_target_entries)" \
    "split_target_entries: comments and blank lines only"
assert_eq $'a\nb' "$(printf 'a\tb\r\n' | split_target_entries)" \
    "split_target_entries: tabs and CRLF"

# --- target_normalize_entry ---
assert_eq "::1" "$(target_normalize_entry '[::1]')" "target_normalize_entry: brackets removed"
assert_eq "example.com" "$(target_normalize_entry 'example.com')" "target_normalize_entry: plain name unchanged"

# --- target_reject_reason: valid entries ---
_tt_reason() { target_reject_reason "$1" "${2:-list}"; }
assert_eq "" "$(_tt_reason 10.0.0.1)" "target_reject_reason: IPv4 accepted"
assert_eq "" "$(_tt_reason 2001:db8::1)" "target_reject_reason: IPv6 accepted"
assert_eq "" "$(_tt_reason example.com)" "target_reject_reason: hostname accepted"
assert_eq "" "$(_tt_reason 10.0.0.0/24)" "target_reject_reason: IPv4 range accepted"
assert_eq "" "$(_tt_reason 2001:db8::/64)" "target_reject_reason: IPv6 range accepted"
assert_eq "" "$(_tt_reason '[::1]')" "target_reject_reason: bracketed IPv6 accepted"
assert_match 'prefix' "$(_tt_reason 'http://example.com')" "target_reject_reason: URL scheme"
assert_match 'Do not add a port' "$(_tt_reason 'example.com:443')" "target_reject_reason: host:port"
assert_match 'user@host' "$(_tt_reason 'user@example.com')" "target_reject_reason: user@host"
assert_match 'Wildcards' "$(_tt_reason '10.0.*.*')" "target_reject_reason: wildcard"
assert_match '0-255' "$(_tt_reason '10.0.0.999')" "target_reject_reason: bad IPv4 octet"
assert_match '0 to 32' "$(_tt_reason '10.0.0.0/33')" "target_reject_reason: bad IPv4 prefix"
assert_match '0 to 128' "$(_tt_reason '2001:db8::/129')" "target_reject_reason: bad IPv6 prefix"
assert_match 'path or slash' "$(_tt_reason 'example.com/path')" "target_reject_reason: path"
assert_match 'square brackets' "$(_tt_reason '[::1]:80')" "target_reject_reason: bracketed with port"
assert_match 'too long' "$(_tt_reason "$(printf 'a%.0s' $(seq 1 300))")" "target_reject_reason: too long"
assert_match 'Not an IP address' "$(_tt_reason 'bad_host.com')" "target_reject_reason: invalid name"
_tt_file_dir="$(mktemp -d)"
printf '10.0.0.1\n' > "${_tt_file_dir}/list.txt"
assert_match 'That is a file' "$(_tt_reason "${_tt_file_dir}/list.txt" "-H")" "target_reject_reason: -H file hint"
assert_match 'path or slash' "$(_tt_reason "${_tt_file_dir}/list.txt" "list")" "target_reject_reason: file hint only for -H"
rm -rf "${_tt_file_dir}"

# --- parse_target_list: accepted, duplicates, rejected ---
_tt_parse_case() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    EXCLUDE_FILE=""
    TL_INPUT=()
    while IFS= read -r entry; do TL_INPUT+=("$entry"); done < <(
        printf '%s\n' '10.0.0.1, 10.0.0.2' '10.0.0.1' 'bad!!' | split_target_entries
    )
    parse_target_list false "list" >/dev/null 2>&1
    printf '%d|%d|%d|%d|%s' "${#TL_ACCEPTED[@]}" "${#TL_DUPLICATES[@]}" \
        "${#TL_REJECTED[@]}" "${#TL_TARGETS[@]}" "${TL_TARGETS[*]}"
)
assert_eq "2|1|1|2|10.0.0.1 10.0.0.2" "$(_tt_parse_case)" \
    "parse_target_list: counts accepted, duplicate and rejected entries"

# --- parse_target_list: exclusion file ---
_tt_exclude_case() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    printf '10.0.0.2\n' > excl.txt
    EXCLUDE_FILE="$tmp/excl.txt"
    TL_INPUT=(10.0.0.1 10.0.0.2)
    parse_target_list false "list" >/dev/null 2>&1
    printf '%d|%d|%s' "${#TL_ACCEPTED[@]}" "${#TL_EXCLUDED[@]}" "${TL_TARGETS[*]}"
)
assert_eq "1|1|10.0.0.1" "$(_tt_exclude_case)" "parse_target_list: exclude file is honoured"

# --- parse_target_list: CIDR expansion with a stub (no network) ---
_tt_cidr_case() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    cat > fake-nmap <<'STUB'
#!/bin/sh
printf '%s
' 'Nmap scan report for 10.0.0.1' 'Nmap scan report for 10.0.0.2'
STUB
    chmod +x fake-nmap
    NMAPPATH="$tmp/fake-nmap"
    EXCLUDE_FILE=""
    TL_INPUT=("10.0.0.0/30")
    parse_target_list true "list" >/dev/null 2>&1
    printf '%d|%s|%s' "${#TL_TARGETS[@]}" "${TL_RANGES[0]:-}" "${TL_TARGETS[*]}"
)
assert_eq "2|10.0.0.0/30|2|0|0|10.0.0.1 10.0.0.2" "$(_tt_cidr_case)" \
    "parse_target_list: range expands to addresses"

# --- parse_target_list: range overlap counts duplicates, exclusions apply ---
_tt_cidr_edges() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    cat > fake-nmap <<'STUB'
#!/bin/sh
printf '%s
' 'Nmap scan report for 10.0.0.1' 'Nmap scan report for 10.0.0.2'
STUB
    chmod +x fake-nmap
    NMAPPATH="$tmp/fake-nmap"
    printf '10.0.0.2\n' > excl.txt
    EXCLUDE_FILE="$tmp/excl.txt"
    TL_INPUT=("10.0.0.0/30" "10.0.0.1")
    parse_target_list true "list" >/dev/null 2>&1
    printf '%d|%d|%d|%s' "${#TL_TARGETS[@]}" "${#TL_DUPLICATES[@]}" "${#TL_EXCLUDED[@]}" "${TL_TARGETS[*]}"
)
assert_eq "1|1|1|10.0.0.1" "$(_tt_cidr_edges)" \
    "parse_target_list: range overlap and exclusion"

# --- parse_target_list: a range that cannot expand is rejected ---
_tt_bad_cidr() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    printf '%s\n' '#!/bin/sh' 'exit 1' > fake-nmap
    chmod +x fake-nmap
    NMAPPATH="$tmp/fake-nmap"
    EXCLUDE_FILE=""
    TL_INPUT=("10.0.0.0/30")
    parse_target_list true "list" >/dev/null 2>&1
    printf '%d|%d' "${#TL_TARGETS[@]}" "${#TL_REJECTED[@]}"
)
assert_eq "0|1" "$(_tt_bad_cidr)" "parse_target_list: failed expansion is rejected, not scanned"

# --- print_target_preview: summary and confirmation ---
_tt_preview_output() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    EXCLUDE_FILE=""
    AUTOPILOT=false
    TL_INPUT=(10.0.0.1 10.0.0.1 bad!!)
    parse_target_list false "list" >/dev/null 2>&1
    print_target_preview "my list" false
)
_tt_preview_text="$(_tt_preview_output)"
assert_match 'Target list: my list' "$_tt_preview_text" "preview: source label"
assert_match 'Entries read: 3' "$_tt_preview_text" "preview: entries read"
assert_match 'Accepted: 1' "$_tt_preview_text" "preview: accepted count"
assert_match 'Duplicates removed: 1' "$_tt_preview_text" "preview: duplicate count"
assert_match 'Rejected entries:' "$_tt_preview_text" "preview: rejected entries listed"
assert_match 'Only scan systems you own' "$_tt_preview_text" "preview: permission reminder"

_tt_preview_decline() (
    TL_INPUT=(10.0.0.1)
    TL_ACCEPTED=(10.0.0.1) TL_TARGETS=(10.0.0.1) TL_REJECTED=() TL_DUPLICATES=() TL_EXCLUDED=() TL_RANGES=()
    TL_INPUT_COUNT=1
    declare -gA TL_KIND_COUNT=([ipv4]=1 [ipv6]=0 [hostname]=0 [cidr]=0)
    if print_target_preview "list" true >/dev/null <<< "n"; then echo yes; else echo no; fi
)
assert_eq "no" "$(_tt_preview_decline)" "preview: answering n stops the run"
_tt_preview_accept() (
    TL_INPUT=(10.0.0.1)
    TL_ACCEPTED=(10.0.0.1) TL_TARGETS=(10.0.0.1) TL_REJECTED=() TL_DUPLICATES=() TL_EXCLUDED=() TL_RANGES=()
    TL_INPUT_COUNT=1
    declare -gA TL_KIND_COUNT=([ipv4]=1 [ipv6]=0 [hostname]=0 [cidr]=0)
    if print_target_preview "list" true >/dev/null <<< "y"; then echo yes; else echo no; fi
)
assert_eq "yes" "$(_tt_preview_accept)" "preview: answering y continues"
_tt_preview_prompt() (
    TL_INPUT=(10.0.0.1)
    TL_ACCEPTED=(10.0.0.1) TL_TARGETS=(10.0.0.1) TL_REJECTED=() TL_DUPLICATES=() TL_EXCLUDED=() TL_RANGES=()
    TL_INPUT_COUNT=1
    declare -gA TL_KIND_COUNT=([ipv4]=1 [ipv6]=0 [hostname]=0 [cidr]=0)
    print_target_preview "list" true <<< "y"
)
assert_match 'Continue with 1 target[?] \[Y/n\]' "$(_tt_preview_prompt)" "preview: question names the target count"

# --- dry_run_target_summary: offline, no expansion, no files ---
_tt_dry_run() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp" || exit 1
    printf '10.0.0.1\n10.0.0.0/24\n10.0.0.999\n' > list.txt
    NMAPPATH="/nonexistent/nmap"
    dry_run_target_summary "" "$tmp/list.txt"
    printf 'rc=%s files=%s' "$?" "$(find . -type f | wc -l | tr -d ' ')"
)
assert_match '2 accepted, 1 rejected' "$(_tt_dry_run)" "dry run: counts valid and invalid entries"
assert_match 'rc=0 files=1' "$(_tt_dry_run)" "dry run: no expansion and no new files"

assert_exit 2 dry_run_target_summary "" "/nonexistent/list.txt"
_tt_dry_all_bad() (
    local tmp
    tmp="$(mktemp -d)" || exit 1
    trap 'rm -rf "$tmp"' EXIT
    printf '10.0.0.999\n' > "$tmp/list.txt"
    dry_run_target_summary "" "$tmp/list.txt" >/dev/null
)
assert_exit 1 _tt_dry_all_bad
