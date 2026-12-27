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
    if [[ "${2:-}" == html ]]; then REPORT_HTML=true; NMAP_XML=false; fi
    elapsedStart="$(date +%s)"
    init_phases All
    PHASE_NOTE=()
    case "$1" in
        partial)
            PHASE_STATUS[Port]=done
            PHASE_STATUS[Script]=error
            PHASE_STATUS[Full]=timeout
            PHASE_STATUS[Service]=skipped
            PHASE_NOTE[Service]='discovery did not run'
            PHASE_STATUS[UDP]=skipped
            PHASE_NOTE[UDP]='needs root'
            PHASE_STATUS[UDP_Service]=skipped
            PHASE_NOTE[UDP_Service]='needs root'
            PHASE_STATUS[Vulns]=skipped
            PHASE_NOTE[Vulns]=resumed
            cp "$SCRIPT_DIR/tests/fixtures/Port_testhost.nmap" nmap/Port_testhost.nmap
            echo '53/udp open|filtered domain' > nmap/UDP_testhost.nmap
            echo 'CVE-2000-1234' > nmap/CVEs_testhost.nmap ;;
        unsafe)
            osType='<script>alert(1)</script>'
            printf '%s\\n' '80/tcp open http <img src=x onerror=oops> A&B|C' > nmap/Port_testhost.nmap ;;
        empty) SCAN_PHASES=() ;;
        complete) init_phases Port; PHASE_STATUS[Port]=done ;;
    esac
    generate_report testhost >/dev/null || exit 1
    if [[ "${2:-}" == html ]]; then
        cat summary.html
    else
        sed -n '/^# Reconnaissance Report/,$p' summary.md
    fi
)
_report_partial="$(_render_sample_report partial)"
assert_match 'Steps finished in this run: 1 of 8' "$_report_partial" 'report counts only newly completed phases'
assert_match 'Script .*Failed' "$_report_partial" 'failed phase is named'
assert_match 'Full .*Time limit reached' "$_report_partial" 'timeout is explained'
assert_match 'Service .*no discovery result' "$_report_partial" 'skipped service step explains missing discovery'
assert_match 'UDP .*permission was unavailable' "$_report_partial" 'permission skip is explained'
assert_match 'UDP_Service .*permission was unavailable' "$_report_partial" 'UDP service skip is explained'
assert_match 'Vulns .*Previously completed' "$_report_partial" 'prior completion is distinguished from new work'
assert_match 'Recon .*Completion is unknown' "$_report_partial" 'pending is unknown'
assert_match '## Discovery and service identification' "$_report_partial" 'report separates discovery from identification'
assert_match 'Confirmed open ports: 3. Uncertain port states: 1' "$_report_partial" 'report counts confirmed and uncertain states'
assert_match 'Name from the port number only \(a guess\): 4' "$_report_partial" 'report labels port-table service names as guesses'
assert_match 'This is not the same as closed' "$_report_partial" 'unlisted ports are not called closed'
assert_match '[|] Observation [|] Service evidence [|]' "$_report_partial" 'port table shows the evidence columns'
assert_match 'CVE-2000-1234 .*CVE lookup' "$_report_partial" 'show reference source instead of a diagnosis'
assert_match 'does not prove this system is affected' "$_report_partial" 'CVE limits explained'
_report_empty="$(_render_sample_report empty)"
assert_match 'No phase history' "$_report_empty" 'no phases is not success'
assert_match 'No individual port records' "$_report_empty" 'missing port records explained'
assert_match 'No CVE references' "$_report_empty" 'empty results do not imply safety'
assert_match 'Steps finished in this run: 1 of 1' "$(_render_sample_report complete)" 'complete phase count'
assert_match 'open or filtered [|] domain' "$_report_partial" 'compound states do not shift the service column'

# The browser report works with incomplete data and without XML.
_html_partial="$(_render_sample_report partial html)"
assert_match 'Steps finished in this run: 1 of 8' "$_html_partial" 'HTML counts only fresh completions'
assert_match 'Failed: 1. Timed out: 1' "$_html_partial" 'HTML names distinct failure counts'
assert_match 'Skipped because no discovery result' "$_html_partial" 'HTML explains a service skip'
assert_match 'Confirmed open ports: 3. Uncertain port states: 1' "$_html_partial" 'HTML counts confirmed and uncertain states'
assert_match 'Port number only \(a guess\)' "$_html_partial" 'HTML labels port-table names as guesses'
assert_match 'Discovery and service identification' "$_html_partial" 'HTML separates discovery from identification'
assert_match 'This is not the same as closed' "$_html_partial" 'HTML does not call unlisted ports closed'
assert_match '>Failed</span>' "$_html_partial" 'HTML labels failures in text'
assert_match '>Timed out</span>' "$_html_partial" 'HTML labels timeouts'
assert_match 'permission was unavailable' "$_html_partial" 'HTML explains permission skips'
assert_match '>Reused</span>' "$_html_partial" 'HTML labels prior results'
assert_match 'No outcome recorded' "$_html_partial" 'HTML explains missing outcomes'
assert_match 'open or filtered</td>.*domain</td>' "$_html_partial" 'HTML preserves uncertainty'
assert_match 'CVE-2000-1234.*CVE lookup' "$_html_partial" 'HTML identifies CVE source'
assert_match 'does not prove this system is affected' "$_html_partial" 'HTML explains CVE limitations'
_html_empty="$(_render_sample_report empty html)"
assert_match 'No phase history' "$_html_empty" 'HTML empty history is unknown'
assert_match 'No individual port records' "$_html_empty" 'HTML explains empty port data'
assert_match 'No CVE references' "$_html_empty" 'HTML explains missing CVEs'
assert_match 'All listed steps finished' "$(_render_sample_report complete html)" 'HTML reports successful steps'
_html_unsafe="$(_render_sample_report unsafe html)"
assert_match '&lt;script&gt;alert' "$_html_unsafe" 'HTML escapes metadata'
assert_match '&lt;img src=x onerror=oops&gt; A&amp;B/C' "$_html_unsafe" 'HTML escapes service text and keeps pipes out of columns'
assert_match "default-src 'none'" "$_html_unsafe" 'offline report disallows external loads'
assert_eq 0 "$(grep -Eic '<(img|script|iframe|object|embed|link)[ >]' <<< "$_html_unsafe")" 'no active markup from untrusted text'

_html_failure_test() (
    local work OUTPUTDIR=.
    work="$(mktemp -d)" || exit 1
    trap 'rm -rf -- "$work"' EXIT
    cd "$work" || exit 1
    echo previous > summary.html
    _render_html_report() { echo partial; return 1; }
    if generate_html_report example 0 0; then exit 1; fi
    [[ "$(cat summary.html)" == previous && ! -e "$(find . -name 'summary.html.*' -print -quit)" ]]
)
assert_exit 0 _html_failure_test
