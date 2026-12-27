#!/usr/bin/env bash
# Standalone HTML. Format strings are fixed templates and arguments are text only.
_html_printf() {
    local fmt="$1" value
    shift
    local -a fields=()
    for value in "$@"; do
        value="${value//&/"&amp;"}"
        value="${value//</"&lt;"}"
        value="${value//>/"&gt;"}"
        fields+=("$value")
    done
    # shellcheck disable=SC2059
    printf "$fmt\n" "${fields[@]}"
}

_html_style() {
    cat <<'CSS'
<style>
:root{--ink:#142e40;--muted:#475f70;--edge:#d6e1e6;--teal:#00685c}
*{box-sizing:border-box}
body{margin:0;background:#f2f6f7;color:var(--ink);font:16px/1.55 system-ui,sans-serif;overflow-wrap:anywhere}
main{max-width:980px;margin:auto;padding:32px 24px 56px}
header{background:#112e40;color:white;border-radius:18px;padding:30px 36px}
.brand,nav,footer{display:flex;gap:12px 24px;flex-wrap:wrap;align-items:center}
.brand{justify-content:space-between;font-size:14px;color:#daecf2}
.brand b{display:flex;align-items:center;gap:10px;letter-spacing:.025em;color:#fff}
.brand b:before{content:"";width:16px;height:16px;border:4px double #74e2cc;border-radius:50%}
h1,h2,p{margin:0}
h1{font-size:clamp(1.65rem,5vw,2.7rem);letter-spacing:-.035em;line-height:1.15;margin:26px 0 10px}
header p{color:#c9e1ec;display:flex;gap:6px 24px;flex-wrap:wrap}
nav{padding:18px 4px;font-size:15px}
a{color:var(--teal);text-underline-offset:4px;font-weight:650}
a:focus-visible{outline:3px solid #bf6307;outline-offset:5px}
section{background:white;border:1px solid var(--edge);border-radius:16px;padding:26px 32px;margin-bottom:20px}
h2{font-size:1.4rem;letter-spacing:-.025em;line-height:1.3;margin-bottom:12px}
p,footer{color:var(--muted)}
p+p{margin-top:8px}
.note{border-left:4px solid #778e9b;background:#f0f5f8;padding:12px 16px;margin:12px 0;color:var(--ink)}
.note.warn{border-color:#b76211;background:#fff6e8}
.note.good{border-color:#00806e;background:#e5f6f0}
table{border-collapse:collapse;width:100%;font-size:.94rem;margin:16px 0}
th,td{text-align:left;padding:12px 10px;border-bottom:1px solid var(--edge);vertical-align:top}
thead th{background:#edf3f5;font-size:.82rem;color:#354f61}
td:last-child{font-variant-numeric:tabular-nums}
.tag{display:inline-block;padding:3px 10px;border-radius:7px;font-size:.84rem;font-weight:700;background:#eaf0f6;color:#354f61}
.done{color:#006051;background:#def4ec}
.error{color:#9a2031;background:#ffe7eb}
.timeout{color:#854303;background:#ffedcd}
small{display:block;font-size:.82rem;font-weight:400;color:var(--muted)}
.small,footer{font-size:.88rem}
footer{justify-content:space-between;padding:0 4px}
code{font-size:.93em}
@media(max-width:680px){
main{padding:12px}
header,section{padding:19px 16px}
nav{gap:8px 18px}
table,tbody,tr,td,tbody th{display:block}
thead{position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden}
tr{padding:12px 0;border-top:1px solid var(--edge)}
tbody th,td{padding:3px 0;border:0}
td[data-label]:before{content:attr(data-label) " · ";font-weight:600;color:#475f70}
}
@media print{
body,header,header p,.brand,.brand b{background:white;color:black}
main,header,section{padding:0;max-width:none}
nav,footer a{display:none}
section{border:0;margin:18px 0}
tr,.note{break-inside:avoid}
h2{break-after:avoid}
thead{display:table-header-group}
}
</style>
CSS
}

_html_observation_label() {
    case "$1" in
        confirmed) printf 'Confirmed open' ;;
        *)         printf 'Uncertain' ;;
    esac
}

_html_service_label() {
    case "$1" in
        probe)      printf 'Probe response' ;;
        port_table) printf 'Port number only (a guess)' ;;
        *)          printf 'Not identified' ;;
    esac
}

# Counts for the discovery and service-identification section.
_html_stages() {
    local line port proto state service ver source confirmed=0 uncertain=0
    local probe=0 port_table=0 not_identified=0 ev sv
    if [ "${#all_port_lines[@]}" -gt 0 ]; then
        for line in "${all_port_lines[@]}"; do
            IFS='|' read -r port proto state service ver source <<< "$line"
            ev="$(state_evidence "${state}")"
            sv="$(service_evidence "${service}" "${ver}")"
            if [ "$ev" = "confirmed" ]; then confirmed=$((confirmed + 1)); else uncertain=$((uncertain + 1)); fi
            case "$sv" in
                probe)      probe=$((probe + 1)) ;;
                port_table) port_table=$((port_table + 1)) ;;
                *)          not_identified=$((not_identified + 1)) ;;
            esac
        done
    fi
    echo '<section id="stages"><h2>Discovery and service identification</h2>'
    echo '<p>Discovery asks which ports answer. Service identification asks which software uses a port that discovery confirmed.</p>'
    echo '<p>A step can finish without finding anything. That is different from a step that failed or did not run.</p>'
    printf '<p class="note"><strong>Confirmed open ports: %d. Uncertain port states: %d.</strong></p>\n' "$confirmed" "$uncertain"
    printf '<p class="note"><strong>Service identified by a probe: %d. Name from the port number only (a guess): %d. Not identified: %d.</strong></p>\n' "$probe" "$port_table" "$not_identified"
    echo '<p>A port that is not listed was outside this scan or was not reported as open. This is not the same as closed: it may be filtered or unchecked.</p>'
    echo '<p>A service name without version text can come from the port number alone. Treat it as a guess until a probe confirms it.</p></section>'
}

_html_phases() {
    local phase status meaning elapsed badge tone summary description
    local total=${#SCAN_PHASES[@]} done_count=0 failed=0 timed_out=0
    echo '<section id="steps"><h2>What finished?</h2>'
    if (( total == 0 )); then
        echo '<p class="note">No phase history is available. Completion is unknown.</p></section>'
        return
    fi
    for phase in "${SCAN_PHASES[@]}"; do
        case "${PHASE_STATUS[$phase]:-}" in
            done) done_count=$((done_count + 1)) ;;
            error) failed=$((failed + 1)) ;;
            timeout) timed_out=$((timed_out + 1)) ;;
        esac
    done
    if (( done_count == total )); then
        summary='All listed steps finished. This does not establish that the system is secure.'
        tone=good
    elif (( failed + timed_out > 0 )); then
        summary="Failed: $failed. Timed out: $timed_out. Treat these results as partial."
        tone=warn
    else
        summary='Some steps have no new result. Check the reasons below.'
        tone=neutral
    fi
    printf '<p class="note %s"><strong>Steps finished in this run: %d of %d.</strong> %s</p>\n' "$tone" "$done_count" "$total" "$summary"
    echo '<table aria-label="Step outcomes"><thead><tr><th scope="col">Step</th><th scope="col">Outcome</th><th scope="col">What it means</th><th scope="col">Time</th></tr></thead><tbody>'
    for phase in "${SCAN_PHASES[@]}"; do
        report_phase_detail "$phase"
        description="$(phase_description "$phase")"
        tone=neutral
        case "$status" in
            done) badge=Finished; tone='done'
                [[ "$phase" == Recon ]] || meaning='This step recorded a successful finish.' ;;
            error) badge=Failed; tone=error ;;
            timeout) badge='Timed out'; tone='timeout' ;;
            skipped) badge=Skipped
                [[ "${PHASE_NOTE[$phase]:-}" != resumed ]] || badge='Reused' ;;
            *) badge=Unknown ;;
        esac
        _html_printf '<tr><th scope="row">%s<small>%s</small></th><td><span class="tag %s">%s</span></td><td>%s</td><td data-label="Time">%s</td></tr>' "$phase" "$description" "$tone" "$badge" "$meaning" "$elapsed"
    done
    echo '</tbody></table><p class="small">Time is shown in minutes and seconds. n/a means no duration was recorded. Reused steps are excluded from the finished count.</p></section>'
}

_html_observations() {
    local line port proto state service ver source v vid conf
    echo '<section id="ports"><h2>What do the port results mean?</h2>'
    if (( ${#all_port_lines[@]} == 0 )); then
        echo '<p class="note">No individual port records were available. This does not mean all ports were closed.</p>'
    else
        cat <<'HTML'
<p>A port is a numbered endpoint. <strong>Open</strong> means it was reachable at the time of observation. An open port alone does not establish a vulnerability.</p>
<p><strong>Closed</strong> means no service accepted the connection then. <strong>Filtered</strong> or <strong>open or filtered</strong> means the available evidence was inconclusive.</p>
<table aria-label="Recorded port states"><thead><tr><th scope="col">Port / protocol</th><th scope="col">State</th><th scope="col">Service</th><th scope="col">Version details</th><th scope="col">First recorded by</th><th scope="col">Observation</th><th scope="col">Service evidence</th></tr></thead><tbody>
HTML
        for line in "${all_port_lines[@]}"; do
            # Service banners may contain a pipe. The source is always the last field.
            source="${line##*|}"
            IFS='|' read -r port proto state service ver <<< "${line%|*}"
            case "$source" in
                port_scan) source=Port ;; script_scan) source=Script ;;
                full_scan) source=Full ;; udp_scan) source=UDP ;;
                *) source=Unknown ;;
            esac
            _html_printf '<tr><th scope="row">%s/%s</th><td data-label="State">%s</td><td data-label="Service">%s</td><td data-label="Version">%s</td><td data-label="Source">%s</td><td data-label="Observation">%s</td><td data-label="Service evidence">%s</td></tr>' \
                "$port" "$proto" "${state:-Unknown}" "${service:-Unknown}" "${ver:-Unknown}" "$source" \
                "$(_html_observation_label "$(state_evidence "${state}")")" \
                "$(_html_service_label "$(service_evidence "${service}" "${ver}")")"
        done
        echo '</tbody></table><p class="small">TCP and UDP are communication protocols. Service names and versions can be estimates. Unknown means the detail was unavailable. Evidence labels explain how strong the observation is.</p>'
    fi
    echo '</section><section id="references"><h2>What needs review?</h2>'
    echo '<p>A CVE is a public identifier for a reported software vulnerability. A reference alone does not prove this system is affected.</p>'
    if (( ${#vuln_lines[@]} == 0 )); then
        echo '<p class="note">No CVE references were recorded. This does not establish that the system is secure.</p>'
    else
        echo '<table aria-label="CVE references"><thead><tr><th scope="col">Reference</th><th scope="col">Saved source</th></tr></thead><tbody>'
        for v in "${vuln_lines[@]}"; do
            IFS='|' read -r vid conf <<< "$v"
            source='Script output'
            [[ "$conf" != confirmed ]] || source='CVE lookup'
            _html_printf '<tr><th scope="row">%s</th><td data-label="Source">%s</td></tr>' "$vid" "$source"
        done
        echo '</tbody></table><p>Ask the system owner to compare the installed version and patch history with the vendor&rsquo;s advisory.</p>'
    fi
    echo '</section>'
}

_render_html_report() {
    local host="$1" generated="$2" duration="$3"
    cat <<'HTML'
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
HTML
    _html_printf '<title>Results for %s · NmapReconFlow</title>' "$host"
    _html_style
    echo '</head><body><main id="top"><header>'
    generated="${generated/T/ }"
    _html_printf '<div class="brand"><b>NmapReconFlow</b><span>Generated %s</span></div>' "${generated/Z/ UTC}"
    _html_printf '<h1>Results for %s</h1>' "$host"
    _html_printf '<p><span>Type: %s</span><span>Profile: %s</span><span>Duration: %s</span><span>Estimated OS: %s</span></p>' "$TYPE" "${SCAN_PROFILE:-normal}" "$(format_duration "$duration")" "${osType:-Unknown}"
    echo '</header><nav aria-label="Report sections"><a href="#steps">Step outcomes</a><a href="#ports">Port results</a><a href="#references">CVE references</a></nav>'
    _html_phases
    echo '<p class="note">Saved files may include earlier runs. Missing information is unknown.</p>'
    _html_stages
    _html_observations
    echo '<footer>Private report · Review before sharing<a href="#top">Back to top ↑</a></footer></main></body></html>'
}

# Render from the same in-memory observations as Markdown, including partial runs.
generate_html_report() {
    local temp
    temp="$(mktemp ./summary.html.XXXXXX)" || {
        log_warning 'Cannot create a temporary HTML report. Check folder permissions.'
        return 1
    }
    if [[ ! -d summary.html ]] && (set -o pipefail; _render_html_report "$@" | cat > "$temp") &&
        mv -f "$temp" summary.html; then
        printf 'HTML report saved to: %s/summary.html\n' "$OUTPUTDIR"
    else
        rm -f "$temp"
        log_warning 'Could not save summary.html. Check folder permissions and available space.'
        return 1
    fi
}
