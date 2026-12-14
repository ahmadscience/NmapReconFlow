#!/usr/bin/env bash
# NmapReconFlow - end-to-end smoke test against a local web server.
# Runs real nmap scans of 127.0.0.1, so it needs: nmap, python3.
# Used by CI on Ubuntu, Debian, Kali and macOS. Exit 0 = all checks passed.
#
#   bash tests/e2e.sh            (from the repo root)

set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NRF="${ROOT}/nmapReconFlow.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/nrf_e2e.XXXXXX")"
PORT=8000   # must be in nmap's default top-1000 ports
pass=0
fail=0

ok()   { pass=$((pass + 1)); printf 'ok   - %s\n' "$1"; }
bad()  { fail=$((fail + 1)); printf 'FAIL - %s\n' "$1"; }
check() { local msg="$1"; shift; if "$@"; then ok "${msg}"; else bad "${msg}"; fi; }

# True if an HTTP server on 127.0.0.1:$1 answers within 5s (proxies bypassed).
http_alive() {
    python3 -I -c "
import sys, urllib.request
o = urllib.request.build_opener(urllib.request.ProxyHandler({}))
o.open('http://127.0.0.1:%s/' % sys.argv[1], timeout=5).read()" "$1" >/dev/null 2>&1
}

cleanup() {
    [ -n "${SRV_PID:-}" ] && kill "${SRV_PID}" 2>/dev/null
    rm -rf "${WORK}"
}
trap cleanup EXIT

for t in nmap python3; do
    command -v "$t" >/dev/null 2>&1 || { echo "e2e: $t is required"; exit 2; }
done

cd "${WORK}" || exit 2
mkdir www && echo "hello" > www/index.html
(cd www && exec python3 -m http.server "${PORT}" --bind 127.0.0.1 >/dev/null 2>&1) &
SRV_PID=$!
for _ in $(seq 1 50); do
    (exec 3<>"/dev/tcp/127.0.0.1/${PORT}") 2>/dev/null && break
    sleep 0.2
done

echo "# platform: $(uname -s) $(uname -m), bash ${BASH_VERSION}, $(nmap --version | head -n 1)"

# 1. Invocation compatibility
check "sh/dash invocation re-execs bash" sh -c "sh '${NRF}' --version | grep -q 'NmapReconFlow v'"
check "--version" sh -c "'${NRF}' --version | grep -q 'NmapReconFlow v'"
if [ "$(uname -s)" = "Darwin" ] && [ -x /bin/bash ]; then
    check "macOS /bin/bash 3.2 re-execs Homebrew bash" sh -c "/bin/bash '${NRF}' --version | grep -q 'NmapReconFlow v'"
fi
check "invalid IPv4 octet rejected" sh -c "! '${NRF}' -H 10.0.0.999 -t Port >/dev/null 2>&1"
check "missing flag value rejected" sh -c "! '${NRF}' -H >/dev/null 2>&1"
check "no ANSI escapes when piped" sh -c "! '${NRF}' --help 2>&1 | grep -q \"\$(printf '\\033')\""

# 1b. Guided setup (--wizard): answers piped in. Declining permission must
#     scan nothing; a bad target is re-asked; input ending early aborts.
printf "127.0.0.1\n1\n\n\nn\nwiz_no\nn\n" | "${NRF}" --wizard > wiz_no.log 2>&1
check "wizard: declining permission exits non-zero" [ $? -ne 0 ]
check "wizard: declining permission scans nothing" [ ! -d wiz_no ]
printf '127.0.0.1\n' | "${NRF}" --wizard > wiz_eof.log 2>&1
check "wizard: input ending early aborts cleanly" [ $? -ne 0 ]
printf "bad target!!\n127.0.0.1\n1\n\n\nn\nwiz\ny\n" | "${NRF}" --wizard > wiz.log 2>&1
check "wizard: full run exits 0" [ $? -eq 0 ]
check "wizard: re-asks an invalid target" grep -q "doesn't look like" wiz.log
check "wizard: shows the equivalent command" grep -q 'Running: nmapReconFlow.sh -H 127.0.0.1 -t Port -a -o wiz' wiz.log
check "wizard: scan ran with the chosen settings" grep -q "^${PORT}/tcp" wiz/nmap/Port_127.0.0.1.nmap
check "no arguments without a terminal prints usage" sh -c "'${NRF}' </dev/null 2>&1 | grep -q 'Usage:'"

# 2. Single target: Port + Script + Recon, all report/export formats
_s0="$(date +%s)"
"${NRF}" -H 127.0.0.1 -t Recon -a --format both --html -o single > single.log 2>&1
rc=$?
SINGLE_SECS=$(( $(date +%s) - _s0 ))
# Per-phase timing, for diagnosing slow platforms from the CI log.
awk '/^phases:/{p=1;next} p&&/^---/{exit} p&&/name:/{n=$3} p&&/duration_seconds:/{printf "# timing: %s phase %ss\n", n, $2}' single/summary.md 2>/dev/null
echo "# timing: whole Recon run ${SINGLE_SECS}s"
check "single-target Recon run exits 0 (rc=${rc})" [ "${rc}" -eq 0 ]
T="single"
check "Port scan found ${PORT}" grep -q "^${PORT}/tcp" "${T}/nmap/Port_127.0.0.1.nmap"
check "Script scan wrote -oN/-oX/-oG" sh -c "[ -s '${T}/nmap/Script_127.0.0.1.nmap' ] && [ -s '${T}/nmap/Script_127.0.0.1.xml' ] && [ -s '${T}/nmap/Script_127.0.0.1.gnmap' ]"
check "recon recommendations written" [ -f "${T}/nmap/Recon_127.0.0.1.nmap" ]
check "summary.md has YAML port ${PORT}" grep -q "port: ${PORT}" "${T}/summary.md"
check "summary.json is valid JSON" sh -c "python3 -I -m json.tool '${T}/summary.json' >/dev/null"
check "summary.html rendered" grep -qi '<html' "${T}/summary.html"
check "HTML explains outcomes" grep -q 'Steps finished in this run' "${T}/summary.html"
check "HTML explains CVEs" grep -q 'A CVE is a public identifier' "${T}/summary.html"
check "exports/services.csv has ${PORT}" grep -q ",${PORT},\"tcp\"" "${T}/exports/services.csv"
check "exports/urls.txt has web URL" grep -qx "http://127.0.0.1:${PORT}" "${T}/exports/urls.txt"
check "exports/host_port.txt" grep -qx "127.0.0.1:${PORT}" "${T}/exports/host_port.txt"
# (CI runners may have other services on 127.0.0.1: check membership, not equality)
check "exports/tcp_ports.txt" grep -qE "(^|,)${PORT}(,|\$)" "${T}/exports/tcp_ports.txt"
check "exports/nmap_merged.xml is well-formed" python3 -I -c "import xml.dom.minidom as m; m.parse('${T}/exports/nmap_merged.xml')"
check "exports/services.jsonl is valid JSON Lines" python3 -I -c "
import json
for line in open('${T}/exports/services.jsonl'):
    json.loads(line)"
check "run log written" [ -s "${T}/nmapReconFlow_127.0.0.1_Recon.txt" ]
check "phase headers printed with colors off" grep -q -- '-----Starting Port Scan' "${T}/nmapReconFlow_127.0.0.1_Recon.txt"
check "no stray progress bars in run log" sh -c "! grep -q 'In progress:' '${T}/nmapReconFlow_127.0.0.1_Recon.txt'"

check "recommendations are review only" grep -q 'No follow-up tools ran' "${T}/nmap/Recon_127.0.0.1.nmap"
check "no automatic follow-up results" test ! -e "${T}/recon/nikto_127.0.0.1_${PORT}.txt"

# 3. Resume: completed phases are skipped
"${NRF}" -H 127.0.0.1 -t Recon -a --resume -o single > resume.log 2>&1
check "--resume run exits 0" [ $? -eq 0 ]

# 4. Explore + export + diff (no scanning)
check "--explore summary" sh -c "'${NRF}' --explore '${T}' summary | grep -q '127.0.0.1'"
check "--explore ports filter" sh -c "'${NRF}' --explore '${T}' ports http | grep -q '${PORT}'"
check "--explore urls" sh -c "'${NRF}' --explore '${T}' urls | grep -qx 'http://127.0.0.1:${PORT}'"
check "--explore search" sh -c "'${NRF}' --explore '${T}' search SimpleHTTP | grep -q Script_127.0.0.1"
rm -rf "${T}/exports"
check "--export rebuilds exports" sh -c "'${NRF}' --export '${T}' >/dev/null && [ -s '${T}/exports/services.csv' ]"
"${NRF}" --diff "${T}" "${T}" > diff.log 2>&1
check "--diff identical runs exits 0" [ $? -eq 0 ]

# 5. Campaign from stdin (echo | -f -), with an invalid entry and an exclusion
printf '127.0.0.2\n' > excl.txt
printf '127.0.0.1\n10.0.0.999\n127.0.0.2\nlocalhost\n' \
    | "${NRF}" -f - -t Port -x excl.txt -P 2 -o camp > camp.log 2>&1
rc=$?
check "stdin campaign exits 0 (rc=${rc})" [ "${rc}" -eq 0 ]
CS="$(ls -d camp/campaign_*/ 2>/dev/null | head -n 1)"
check "campaign summary lists 127.0.0.1 done" grep -q '| 127.0.0.1 | done |' "${CS}campaign_summary.md"
check "campaign skipped invalid target" grep -q 'Skipping invalid target: 10.0.0.999' camp.log
check "campaign honoured exclude file" sh -c "! [ -d '${CS}127.0.0.2' ]"
check "campaign aggregated exports" grep -q '127.0.0.1' "${CS}exports/hosts.txt"
check "campaign open_ports counted" grep -qE 'open_ports: [1-9][0-9]*$' "${CS}campaign_summary.md"
check "campaign counts are single numbers (no '0\\n0' bug)" sh -c "! grep -qE '^ *[0-9]+$' '${CS}campaign_summary.md'"

# 6. Scope: excluded single target refused
printf '127.0.0.1\n' > excl2.txt
check "excluded single target refused" sh -c "! '${NRF}' -H 127.0.0.1 -t Port -x excl2.txt -o nope >/dev/null 2>&1"

# 6b. A pasted -H list becomes a campaign. Invalid and duplicate entries are
#     shown before any scan; --no-report still writes the progress record.
"${NRF}" -H '127.0.0.1, 10.0.0.999 127.0.0.1' -t Port -a --no-report --no-exports \
    -o listcamp > listcamp.log 2>&1
rc=$?
check "pasted -H list exits 0 (rc=${rc})" [ "${rc}" -eq 0 ]
check "pasted list source label" grep -q 'Target list: command line (-H)' listcamp.log
check "pasted list preview counts" sh -c "grep -q 'Entries read: 3' listcamp.log && grep -q 'Accepted: 1' listcamp.log && grep -q 'Rejected: 1' listcamp.log && grep -q 'Duplicates removed: 1' listcamp.log"
check "pasted list names the bad entry" grep -q '10.0.0.999' listcamp.log
LC="$(ls -d listcamp/campaign_*/ 2>/dev/null | head -n 1)"
check "pasted list ran the valid target" grep -q '| 127.0.0.1 | done |' "${LC}campaign_summary.md"
check "--no-report still writes progress.md" [ -f "${LC}127.0.0.1/progress.md" ]
check "progress.md is not called a report" grep -q 'This file is written while the run is in progress' "${LC}127.0.0.1/progress.md"

# 6c. Offline preview of a list: counts only, no DNS, no files.
"${NRF}" --dry-run -H '127.0.0.1, 10.0.0.999' -t Port -o dryout > dry_list.log 2>&1
check "dry-run list exits 0" [ $? -eq 0 ]
check "dry-run list counts entries" grep -q '1 accepted, 1 rejected' dry_list.log
check "dry-run list creates nothing" [ ! -e dryout ]
check "dry-run list does not expand ranges or resolve names" sh -c "! grep -q 'Nmap scan report' dry_list.log"

# 7. Signals: TERM stops the run and leaves no nmap behind
"${NRF}" -H 127.0.0.1 -t Full -a --profile stealth -o sigtest > sig.log 2>&1 &
SIG_PID=$!
sleep 6
kill -TERM "${SIG_PID}" 2>/dev/null
wait "${SIG_PID}" 2>/dev/null
sleep 3
check "TERM leaves no orphaned nmap" sh -c "! ps -A -o args | grep -v grep | grep -q 'nmap.*sigtest\\|nmap.*Full_127.0.0.1'"
check "stealth profile accepted by nmap (scan-delay in ms)" sh -c "! grep -q 'QUITTING' sig.log"
check "TERM writes progress.md" [ -f sigtest/progress.md ]
check "TERM leaves the phase marked running" grep -q 'Full=running' sigtest/.nmapReconFlow.state
check "TERM keeps the unfinished nmap output" [ -f sigtest/nmap/Full_127.0.0.1.nmap ]
check "TERM snapshot is honest about unfinished work" sh -c "grep -q 'Started, no finish recorded' sigtest/progress.md && grep -q 'partial' sigtest/progress.md"

before_sig="$(find sigtest -type f -exec cksum {} + | LC_ALL=C sort)"
"${NRF}" --recover sigtest > recover_sig.log 2>&1
check "recover interrupted run exits 1" [ $? -eq 1 ]
check "recover names the unfinished phase" grep -q 'Full .*started, no finish recorded' recover_sig.log
check "recover reports partial output" grep -q 'Partial nmap files' recover_sig.log
check "recover suggests the exact resume command" grep -q 'To continue: nmapReconFlow.sh -H 127.0.0.1 -t Full -o sigtest --resume' recover_sig.log
check "recover did not change the interrupted folder" [ "${before_sig}" = "$(find sigtest -type f -exec cksum {} + | LC_ALL=C sort)" ]

# 7b. Resuming an interrupted phase keeps the unfinished output as evidence.
"${NRF}" -H 127.0.0.1 -t Full -a --profile stealth --resume -o sigtest > sigresume.log 2>&1 &
RESUME_PID=$!
sleep 3
kill -TERM "${RESUME_PID}" 2>/dev/null
wait "${RESUME_PID}" 2>/dev/null
sleep 1
check "resume kept the unfinished nmap output as .partial" sh -c "ls sigtest/nmap/*.partial.* >/dev/null 2>&1"
check "resume announced the kept file" grep -q 'Kept incomplete output as' sigresume.log

# 8. UDP scan. Needs root; the Debian and Kali CI containers run as root,
#    Ubuntu and macOS runners do not. Localhost UDP is fast.
if [ "$(id -u)" = "0" ]; then
    "${NRF}" -H 127.0.0.1 -t UDP -a --no-exports -o udp > udp.log 2>&1
    rc=$?
    check "UDP run exits 0 (rc=${rc})" [ "${rc}" -eq 0 ]
    check "UDP phase ran as root (not skipped)" grep -qx 'UDP=done' udp/.nmapReconFlow.state
    check "UDP scan wrote nmap output" [ -s "udp/nmap/UDP_127.0.0.1.nmap" ]
    check "UDP not reported as needing root" sh -c "! grep -q 'needs root' udp.log"
else
    echo "# (not root; skipping UDP scan check - run in the Debian/Kali CI job)"
fi

# 8b. The signal (7) and UDP (8) tests must not disturb processes the tool
#     does not own: the web server started at the top must still answer.
check "unrelated web server still alive after signal/UDP tests" http_alive "${PORT}"

# 9. Recovery of a complete run is read-only and exits 0.
before_rec="$(find "${LC}127.0.0.1" -type f -exec cksum {} + | LC_ALL=C sort)"
"${NRF}" --recover "${LC}127.0.0.1" > recover_ok.log 2>&1
check "recover complete run exits 0" [ $? -eq 0 ]
check "recover complete run says every step finished" grep -q 'every recorded step finished' recover_ok.log
check "recover complete run writes nothing" [ "${before_rec}" = "$(find "${LC}127.0.0.1" -type f -exec cksum {} + | LC_ALL=C sort)" ]
check "recover unreadable folder exits 2" sh -c "'${NRF}' --recover does-not-exist >recover_bad.log 2>&1; [ \$? -eq 2 ]"

# 10. --explore with no view on a non-terminal prints the summary and exits
#     (the menu itself opens only on a TTY; it is unit-tested in test_export.sh).
printf '' | "${NRF}" --explore "${T}" > explore_default.out 2>/dev/null
check "--explore with no view prints summary on non-tty" grep -q '127.0.0.1' explore_default.out

# 11. Real-terminal prompts and live controls. A pipe cannot test /dev/tty, so
#     this runs the script under a pseudo-terminal against the same localhost
#     server. It also proves pause/resume of the real nmap process group.
check "real pty: campaign, resume and live controls" \
    python3 -I "${ROOT}/tests/test_pty.py"

echo
printf '# e2e: %d passed, %d failed\n' "${pass}" "${fail}"
if [ "${fail}" -gt 0 ]; then
    for _log in single.log camp.log sig.log udp.log; do
        [ -f "${_log}" ] || continue
        echo "# --- ${_log} ---"; tail -n 40 "${_log}"
    done
    exit 1
fi
exit 0
