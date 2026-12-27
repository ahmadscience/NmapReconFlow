#!/usr/bin/env bash
# Scope and scan-step regressions. Every case here once scanned an excluded
# host, corrupted a report or recorded the wrong outcome. No network needed.

_scope_file="$(mktemp)"
_scope_set() { printf '%s\n' "$1" > "${_scope_file}"; EXCLUDE_FILE="${_scope_file}"; EXCLUDE_LOADED=""; }

# --- several entries on one line ---
_scope_set '10.0.0.1 10.0.0.2, 10.0.0.3 # lab'
for _ip in 10.0.0.1 10.0.0.2 10.0.0.3; do assert_exit 0 is_excluded "${_ip}"; done
assert_exit 1 is_excluded 10.0.0.4

# --- IPv6 ranges and spellings ---
_scope_set '2001:db8::/33 ::1'
assert_exit 0 is_excluded 2001:db8:0:0::5
assert_exit 0 is_excluded 2001:DB8:7fff::1
assert_exit 1 is_excluded 2001:db8:8000::1
assert_exit 0 is_excluded 0:0:0:0:0:0:0:1
assert_exit 1 is_excluded ::2
assert_eq "20010db8000000000000000000000001" "$(_ip6_hex 2001:db8::1)" "_ip6_hex expands an address"
assert_exit 1 _ip6_hex 1:2:3
assert_exit 1 _ip6_hex 1::2::3

# --- names ignore case and a trailing dot ---
_scope_set 'Printer.Corp.example.'
assert_exit 0 is_excluded printer.corp.example
assert_exit 0 is_excluded PRINTER.corp.example.

# --- entries that cannot be enforced stop the run and never widen scope ---
for _bad in '10.0.0.1-5' '10.0.0.*' '10.0.0.0/33' '1:2:3'; do
    _scope_set "${_bad}"
    assert_exit 1 load_exclusions
    assert_exit 0 is_excluded 192.0.2.1
done
rm -f "${_scope_file}"
EXCLUDE_LOADED=""
assert_exit 0 is_excluded 192.0.2.1

# --- a name that points to an excluded address ---
_scope_name_case() (
    _scope_set '192.0.2.9'
    resolve_addresses() { printf '198.51.100.1\n192.0.2.9\n'; }
    excluded_address_of alias.example
)
assert_eq "192.0.2.9" "$(_scope_name_case)" "any resolved address can match an exclusion"
_scope_resolved_case() (
    _scope_set 'private.example'
    load_exclusions
    resolve_addresses() { printf '192.0.2.44\n'; }
    resolve_exclusions
    is_excluded 192.0.2.44 && write_nmap_excludes /dev/stdout 4
)
assert_eq "192.0.2.44" "$(_scope_resolved_case)" "an excluded name also excludes its address"
rm -f "${_scope_file}"
EXCLUDE_FILE=""; EXCLUDE_LOADED=""

# --- CLI with a stub nmap: what is really sent to nmap ---
_scope_cli() (
    work="$(mktemp -d)" || exit 1
    trap 'rm -rf -- "$work"' EXIT
    mkdir "$work/bin" && cd "$work" || exit 1
    export HOME="$work" CALLS="$work/calls"
    : > "$CALLS"
    cat > bin/nmap <<'STUB'
#!/usr/bin/env bash
[ "$1" = -h ] && { echo "Nmap stub"; exit 0; }
echo "$*" >> "$CALLS"
ARGS="$*"
out=""
while [ $# -gt 0 ]; do [ "$1" = -oN ] && out="$2"; shift; done
[ -n "$out" ] && printf '# Nmap\nPORT STATE SERVICE\n%s\n# Nmap done at now\n' "${ROWS:-}" > "$out"
case " $ARGS " in *" ${FAIL_ON:-none} "*) exit 3 ;; esac
exit 0
STUB
    chmod +x bin/nmap
    run() { "$BASH" "$SCRIPT_DIR/nmapReconFlow.sh" -s "$work/bin/nmap" -a "$@" </dev/null 2>&1; }
    case "$1" in
        hostname)
            echo 127.0.0.1 > skip
            run -H localhost -t Port -x skip -o out >/dev/null
            echo "$?:$(wc -l < "$CALLS" | tr -d ' '):$([ -e out ] && echo folder)" ;;
        campaign)
            echo 127.0.0.1 > skip
            run -H "localhost 127.0.0.3" -t Port -x skip -o out >/dev/null
            echo "$?:$(grep -c localhost "$CALLS"):$(grep -c '127.0.0.3 ' "$CALLS")" ;;
        network)
            echo 127.0.0.77 > skip
            run -H 127.0.0.1 -t Network -x skip -o out >/dev/null
            grep -c -- '--excludefile .nmapReconFlow.exclude' "$CALLS"
            cat out/.nmapReconFlow.exclude ;;
        invalid)
            echo 127.0.0.1-5 > skip
            run -H 127.0.0.2 -t Port -x skip -o out >/dev/null
            echo "$?:$(wc -l < "$CALLS" | tr -d ' ')" ;;
        vulns)
            run -H 127.0.0.1 -t Vulns -o out >/dev/null
            grep -c '^Vulns=done' out/.nmapReconFlow.state
            wc -l < "$CALLS" | tr -d ' ' ;;
        reuse)
            run -H 127.0.0.1 -t Port -o out >/dev/null
            run -H 127.0.0.1 -t Port -o out | grep -c 'Reusing .*earlier run' ;;
        failed)
            FAIL_ON=127.0.0.1 run -H 127.0.0.1 -t Port -o out > log
            echo "$?:$(grep -c 'failed or timed out steps: Port' log):$([ -s out/summary.md ] && echo report)" ;;
        failed_campaign)
            FAIL_ON=127.0.0.1 run -H "127.0.0.1 127.0.0.3" -t Port -o out > log
            echo "$?:$(grep -c 'Targets with errors: 1 of 2' log)"
            grep -hE '^    status:' out/campaign_*/campaign_summary.md | sort ;;
        passed)
            run -H 127.0.0.1 -t Port -o out >/dev/null
            echo "$?" ;;
        unsaved)
            mkdir -p out/summary.html
            run -H 127.0.0.1 -t Port --html -o out >/dev/null
            echo "$?" ;;
        banner)
            ROWS='80/tcp open http Evil|x: [y' run -H 127.0.0.1 -t Port -o out >/dev/null
            grep -E '^    (version|discovered_in):' out/summary.md
            tail -n 1 out/exports/services.csv ;;
    esac
)
assert_eq "1:0:" "$(_scope_cli hostname)" "a hostname for an excluded address is refused before nmap runs"
assert_eq "1:0:1" "$(_scope_cli campaign)" "a campaign skips only the hostname with an excluded address"
assert_eq $'1\n127.0.0.77' "$(_scope_cli network)" "the Network sweep passes exclusions to nmap"
assert_eq "1:0" "$(_scope_cli invalid)" "an unsupported exclusion stops before nmap runs"
assert_eq $'1\n1' "$(_scope_cli vulns)" "Vulns without open ports finishes and sends no invalid scan"
assert_eq "1" "$(_scope_cli reuse)" "a repeated run says that old results were reused"
assert_eq $'    version: "Evil/x: [y"\n    discovered_in: port_scan\n"127.0.0.1",80,"tcp","open","http","Evil/x: [y","port_scan"' \
    "$(_scope_cli banner)" "a pipe in a service banner cannot shift report columns"

# --- exit codes: automation must be able to see a failed step ---
assert_eq "0" "$(_scope_cli passed)" "a run without failed steps exits 0"
assert_eq "1:1:report" "$(_scope_cli failed)" "a failed step exits 1 and still saves the report"
assert_eq $'1:1\n    status: done\n    status: error' "$(_scope_cli failed_campaign)" "a campaign marks only the failed target"
assert_eq "1" "$(_scope_cli unsaved)" "a report that cannot be saved exits 1"
_failed_case() ( SCAN_PHASES=(Port UDP Full Vulns); PHASE_STATUS=([Port]=done [UDP]=skipped [Full]=timeout [Vulns]=error); failed_phases )
assert_eq "Full Vulns" "$(_failed_case)" "timeouts and errors count as failed, skipped steps do not"

# --- DNS answers that are not addresses ---
_dns_case() ( _answer="$1"; host() { printf '%b' "${_answer}"; }; resolve_hostname www.example.com )
assert_eq "" "$(_dns_case 'Host www.example.com not found: 3(NXDOMAIN)\n')" "NXDOMAIN is not reported as an address"
assert_eq "192.0.2.7" "$(_dns_case 'www.example.com is an alias for edge.example.net.\nedge.example.net has address 192.0.2.7\n')" \
    "an alias resolves to its address"

# --- fast discovery runs in the caller's shell, so signals reach the tool ---
_fast_case() (
    work="$(mktemp -d)" || exit 1
    trap 'rm -rf -- "$work"' EXIT
    cd "$work" && mkdir nmap || exit 1
    source "$SCRIPT_DIR/lib/scans.sh"
    DRY_RUN=false FAST_DISCOVERY=naabu
    naabu() { :; }
    run_with_timeout() { CHILD_SEEN=yes; printf 'State: Paused at 10:20:30\nh:443\nh:22\n'; }
    fastDiscovery h 2>/dev/null
    printf '%s|%s' "${CHILD_SEEN:-no}" "${discoveredPorts}"
)
assert_eq "yes|443,22" "$(_fast_case)" "fast discovery keeps process tracking and ignores control messages"
