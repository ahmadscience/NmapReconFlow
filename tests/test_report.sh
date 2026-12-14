#!/usr/bin/env bash
# Tests for lib/report.sh

# --- yaml_escape ---
assert_eq '"hello"' "$(yaml_escape 'hello')" "yaml_escape: plain string"

# Double quotes: say "hi" -> "say \"hi\""
_yaml_quotes_expected="\"say \\\"hi\\\"\""
assert_eq "$_yaml_quotes_expected" "$(yaml_escape 'say "hi"')" "yaml_escape: double quotes"

# Newline handling: literal newline replaced with \n
_input_nl=$'line1\nline2'
_yaml_nl_expected="\"line1\\nline2\""
assert_eq "$_yaml_nl_expected" "$(yaml_escape "$_input_nl")" "yaml_escape: newlines"

# Tab handling: literal tab replaced with \t
_input_tab=$'col1\tcol2'
_yaml_tab_expected="\"col1\\tcol2\""
assert_eq "$_yaml_tab_expected" "$(yaml_escape "$_input_tab")" "yaml_escape: tabs"

# Carriage return handling: literal CR replaced with \r
_input_cr=$'line1\r'
_yaml_cr_expected="\"line1\\r\""
assert_eq "$_yaml_cr_expected" "$(yaml_escape "$_input_cr")" "yaml_escape: carriage returns"

# --- json_escape ---
assert_eq "hello" "$(json_escape 'hello')" "json_escape: plain string"

# Double quotes: say "hi" -> say \"hi\"
_json_quotes_expected="say \\\"hi\\\""
assert_eq "$_json_quotes_expected" "$(json_escape 'say "hi"')" "json_escape: double quotes"

# Forward slashes: path/to/file -> path\/to\/file
_json_slash_expected="path\\/to\\/file"
assert_eq "$_json_slash_expected" "$(json_escape 'path/to/file')" "json_escape: forward slashes"

# Tab handling
_json_tab=$'col1\tcol2'
_json_tab_expected="col1\\tcol2"
assert_eq "$_json_tab_expected" "$(json_escape "$_json_tab")" "json_escape: tabs"

# Newline handling
_json_nl=$'line1\nline2'
_json_nl_expected="line1\\nline2"
assert_eq "$_json_nl_expected" "$(json_escape "$_json_nl")" "json_escape: newlines"

# --- parse_vulns_from_file: IDs only, no URL-mangled duplicates ---
_vf="$(mktemp)"
printf '| vulners:\n|   cpe:/a:openbsd:openssh:7.2:\n|       CVE-2016-6210  7.8  https://vulners.com/cve/CVE-2016-6210\n|       CVE-2016-10009 7.5  https://vulners.com/cve/CVE-2016-10009\n' > "${_vf}"
assert_eq $'CVE-2016-10009|confirmed\nCVE-2016-6210|confirmed' "$(parse_vulns_from_file "${_vf}" confirmed)" \
    "parse_vulns_from_file: unique CVE IDs, URLs not double-counted"
rm -f "${_vf}"

# Render fictional, local results. Never run a network program.
_render_sample_report() (
    local work
    work="$(mktemp -d)" || exit 1
    trap 'rm -rf -- "$work"' EXIT
    cd "$work" || exit 1
    mkdir nmap
    TYPE=All OUTPUTDIR=. REPORT_HTML=false REPORT_FORMAT=markdown GENERATE_REPORT=true
    elapsedStart="$(date +%s)"
    init_phases All
    PHASE_NOTE=()
    case "$1" in
        partial)
            PHASE_STATUS[Port]=done
            PHASE_STATUS[Script]=error
            PHASE_STATUS[Full]=timeout
            PHASE_STATUS[UDP]=skipped
            PHASE_NOTE[UDP]='needs root'
            PHASE_STATUS[Vulns]=skipped
            PHASE_NOTE[Vulns]=resumed
            cp "$SCRIPT_DIR/tests/fixtures/Port_testhost.nmap" nmap/Port_testhost.nmap
            echo '53/udp open|filtered domain' > nmap/UDP_testhost.nmap
            echo 'CVE-2000-1234' > nmap/CVEs_testhost.nmap ;;
        empty) SCAN_PHASES=() ;;
        complete) init_phases Port; PHASE_STATUS[Port]=done ;;
    esac
    generate_report testhost >/dev/null || exit 1
    sed -n '/^# Reconnaissance Report/,$p' summary.md
)
_report_partial="$(_render_sample_report partial)"
assert_match 'Steps finished in this run: 1 of 6' "$_report_partial" 'report counts only newly completed phases'
assert_match 'Script .*Failed' "$_report_partial" 'failed phase is named'
assert_match 'Full .*Time limit reached' "$_report_partial" 'timeout is explained'
assert_match 'UDP .*permission was unavailable' "$_report_partial" 'permission skip is explained'
assert_match 'Vulns .*Previously completed' "$_report_partial" 'prior completion is distinguished from new work'
assert_match 'Recon .*Completion is unknown' "$_report_partial" 'pending is unknown'
assert_match 'CVE-2000-1234 .*CVE lookup' "$_report_partial" 'show reference source instead of a diagnosis'
assert_match 'does not prove this system is affected' "$_report_partial" 'CVE limits explained'
_report_empty="$(_render_sample_report empty)"
assert_match 'No phase history' "$_report_empty" 'no phases is not success'
assert_match 'No individual port records' "$_report_empty" 'missing port records explained'
assert_match 'No CVE references' "$_report_empty" 'empty results do not imply safety'
assert_match 'Steps finished in this run: 1 of 1' "$(_render_sample_report complete)" 'complete phase count'
assert_match 'open or filtered [|] domain' "$_report_partial" 'compound states do not shift the service column'
