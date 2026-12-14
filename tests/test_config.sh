#!/usr/bin/env bash
# Tests for lib/config.sh

# --- detect_platform ---
# detect_platform was already called by the runner; verify results
_current_os="$(uname -s)"
if [ "$_current_os" = "Linux" ]; then
    assert_eq "true" "$IS_LINUX" "detect_platform: IS_LINUX is true on Linux"
    assert_eq "false" "$IS_MACOS" "detect_platform: IS_MACOS is false on Linux"
    assert_eq "W" "$PING_TIMEOUT_FLAG" "detect_platform: PING_TIMEOUT_FLAG is W on Linux"
elif [ "$_current_os" = "Darwin" ]; then
    assert_eq "false" "$IS_LINUX" "detect_platform: IS_LINUX is false on macOS"
    assert_eq "true" "$IS_MACOS" "detect_platform: IS_MACOS is true on macOS"
    assert_eq "t" "$PING_TIMEOUT_FLAG" "detect_platform: PING_TIMEOUT_FLAG is t on macOS"
fi

# --- set_defaults: timeout variables are set and positive ---
_timeout_vars=(
    TIMEOUT_NMAP_PORT
    TIMEOUT_NMAP_FULL
    TIMEOUT_NMAP_SCRIPT
    TIMEOUT_NMAP_UDP
    TIMEOUT_NMAP_VULNS
    TIMEOUT_RECON_DEFAULT
)
for _tvar in "${_timeout_vars[@]}"; do
    _tval="${!_tvar}"
    _is_positive="false"
    [ -n "$_tval" ] && [ "$_tval" -gt 0 ] 2>/dev/null && _is_positive="true"
    assert_eq "true" "$_is_positive" "set_defaults: ${_tvar} is set and positive (=${_tval})"
done

# --- set_defaults: NMAP_TIMING ---
assert_eq "4" "$NMAP_TIMING" "set_defaults: NMAP_TIMING defaults to 4"

# --- set_defaults: REPORT_FORMAT ---
assert_eq "markdown" "$REPORT_FORMAT" "set_defaults: REPORT_FORMAT defaults to markdown"

# --- set_defaults: DRY_RUN ---
assert_eq "false" "$DRY_RUN" "set_defaults: DRY_RUN defaults to false"

# --- set_defaults: new feature toggles ---
assert_eq "false" "$REPORT_HTML" "set_defaults: REPORT_HTML defaults to false"
assert_eq "false" "$RUN_BRUTE" "set_defaults: RUN_BRUTE defaults to false"
assert_eq "slack" "$NOTIFY_STYLE" "set_defaults: NOTIFY_STYLE defaults to slack"
assert_eq "" "$NOTIFY_WEBHOOK" "set_defaults: NOTIFY_WEBHOOK empty by default"
assert_eq "true" "$LIVE_CONTROLS" "set_defaults: LIVE_CONTROLS defaults to true"

# --- send_notification: no-op when webhook unset ---
NOTIFY_WEBHOOK=""
assert_exit 0 send_notification "test message"

# --- send_notification: dry-run does not call curl ---
NOTIFY_WEBHOOK="https://example.invalid/hook"
DRY_RUN=true
assert_exit 0 send_notification "dry-run message"
DRY_RUN=false
NOTIFY_WEBHOOK=""

# --- set_defaults: scan profile + per-port defaults ---
assert_eq "normal" "$SCAN_PROFILE" "set_defaults: SCAN_PROFILE defaults to normal"
assert_eq "false" "$RECON_PER_PORT_DIRS" "set_defaults: RECON_PER_PORT_DIRS defaults to false"

# --- apply_scan_profile: tuning knobs per profile ---
# Run in subshells (unset knobs first) so the parent shell's config is untouched.
_profile_knobs() {
    (
        unset NMAP_TIMING NMAP_MAX_RATE NMAP_MAX_RETRIES NMAP_MAX_SCAN_DELAY
        SCAN_PROFILE="$1"
        apply_scan_profile 2>/dev/null
        printf '%s:%s:%s:%s' "${NMAP_TIMING}" "${NMAP_MAX_RATE}" "${NMAP_MAX_RETRIES}" "${NMAP_MAX_SCAN_DELAY}"
    )
}
assert_eq "2:100:2:200"  "$(_profile_knobs stealth)"    "apply_scan_profile: stealth tuning"
assert_eq "4:500:1:20"   "$(_profile_knobs normal)"     "apply_scan_profile: normal tuning"
assert_eq "5:5000:1:5"   "$(_profile_knobs aggressive)" "apply_scan_profile: aggressive tuning"

# --- set_speed_profile: explicit values, used by the live speed keys ---
_speed_knobs() {
    (
        set_speed_profile "$1" 2>/dev/null
        printf '%s:%s:%s:%s:%s' "${SCAN_PROFILE}" "${NMAP_TIMING}" "${NMAP_MAX_RATE}" \
            "${NMAP_MAX_RETRIES}" "${NMAP_MAX_SCAN_DELAY}"
    )
}
assert_eq "stealth:2:100:2:200" "$(_speed_knobs stealth)" "set_speed_profile: stealth tuning"
assert_eq "normal:4:500:1:20" "$(_speed_knobs normal)" "set_speed_profile: normal tuning"
assert_eq "aggressive:5:5000:1:5" "$(_speed_knobs aggressive)" "set_speed_profile: aggressive tuning"
assert_exit 1 set_speed_profile bogus

# --- apply_scan_profile: explicit knob overrides the profile ---
assert_eq "7:100:2:200" "$(
    unset NMAP_MAX_RATE NMAP_MAX_RETRIES NMAP_MAX_SCAN_DELAY
    NMAP_TIMING=7 SCAN_PROFILE=stealth
    apply_scan_profile 2>/dev/null
    printf '%s:%s:%s:%s' "${NMAP_TIMING}" "${NMAP_MAX_RATE}" "${NMAP_MAX_RETRIES}" "${NMAP_MAX_SCAN_DELAY}"
)" "apply_scan_profile: explicit NMAP_TIMING wins over profile"

# --- apply_scan_profile: name normalization ---
_profile_name() { ( SCAN_PROFILE="$1"; apply_scan_profile 2>/dev/null; printf '%s' "${SCAN_PROFILE}" ); }
assert_eq "normal"  "$(_profile_name bogus)"   "apply_scan_profile: unknown profile falls back to normal"
assert_eq "stealth" "$(_profile_name stealth)" "apply_scan_profile: keeps valid profile name"

# --- nmap_delay_arg: bare numbers are milliseconds (nmap reads bare = seconds) ---
assert_eq "20ms"  "$(nmap_delay_arg 20)"    "nmap_delay_arg: 20 -> 20ms"
assert_eq "200ms" "$(nmap_delay_arg 200)"   "nmap_delay_arg: 200 -> 200ms (stealth)"
assert_eq "1s"    "$(nmap_delay_arg 1s)"    "nmap_delay_arg: unit kept"
assert_eq "500ms" "$(nmap_delay_arg 500ms)" "nmap_delay_arg: ms kept"

# --- tool_package / install_hint: per package manager ---
assert_eq "ldap-utils" "$(PKG_MANAGER=apt tool_package ldapsearch)" "tool_package: apt ldapsearch"
assert_eq "exploitdb" "$(PKG_MANAGER=brew tool_package searchsploit)" "tool_package: brew searchsploit"
assert_eq "nikto" "$(PKG_MANAGER=apt tool_package nikto)" "tool_package: identity mapping"
assert_eq "sudo apt install -y nikto dnsutils" "$(PKG_MANAGER=apt install_hint 'nikto dig host')" \
    "install_hint: apt, de-duplicated packages"
assert_eq "brew install nikto exploitdb" "$(PKG_MANAGER=brew install_hint 'nikto searchsploit')" "install_hint: brew"

# --- detect_platform: package manager detected on this runner ---
if [ "$(uname -s)" = "Darwin" ]; then
    assert_eq "brew" "${PKG_MANAGER}" "detect_platform: macOS uses brew"
elif grep -qiE '^(ID|ID_LIKE)=.*(debian|ubuntu|kali)' /etc/os-release 2>/dev/null; then
    assert_eq "apt" "${PKG_MANAGER}" "detect_platform: Debian family uses apt"
fi

# --- find_nmap_datadir: located when nmap is installed ---
if command -v nmap >/dev/null 2>&1; then
    _dd="$(find_nmap_datadir)"
    assert_eq "true" "$([ -d "${_dd}/scripts" ] && echo true || echo false)" "find_nmap_datadir: has scripts/ (${_dd})"
fi

# --- _read_settings accepts LIVE_CONTROLS ---
_settings_file="$(mktemp)"
printf '%s\n' 'LIVE_CONTROLS=true' > "$_settings_file"
LIVE_CONTROLS=false
_read_settings < "$_settings_file" 2>/dev/null
assert_eq "true" "$LIVE_CONTROLS" "_read_settings: LIVE_CONTROLS is accepted"
rm -f "$_settings_file"

# --- resolve_privilege: root needs no sudo prefix ---
if [ "$(id -u)" = "0" ]; then
    assert_eq "0:" "$(resolve_privilege; printf '%s:%s' "$?" "${SUDO_PREFIX}")" "resolve_privilege: root -> no sudo"
fi

# --- colors: disabled when stdout is not a terminal ---
assert_eq "" "$(disable_colors; printf '%s' "${RED}${NC}")" "disable_colors: empty escapes"
