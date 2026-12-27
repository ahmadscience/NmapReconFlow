#!/usr/bin/env bash
# NmapReconFlow - Automated reconnaissance workflow
# Based on nmapAutomator by @21y4d
# https://github.com/ahmadscience/NmapReconFlow

# Keep the lesson usable even on a stock macOS shell, before loading settings.
if [ "${1:-}" = "--sample" ]; then
    if [ "$#" -ne 1 ]; then
        echo 'Use --sample alone. It displays a fictional report offline.' >&2
        exit 2
    fi
    cat <<'LESSON'
Offline sample     No scan was started. No files were created.

PORT      STATE   SERVICE
443/tcp   open    https

Read the row from left to right.
  443/tcp   Port 443 using the TCP protocol.
  open      A connection was accepted when the report was made.
  https     A common service label for this port. The label can be wrong.

Does this show a vulnerability? No. An open port alone cannot tell you
whether access was intended. Check with the system owner before acting.

For another example, read docs/READING_REPORTS.md in the project.
LESSON
    exit 0
fi

# Run under a capable bash no matter how we were started:
#  - `sh nmapReconFlow.sh` (dash on Debian/Ubuntu) or `zsh nmapReconFlow.sh`
#    (macOS default shell) -> re-exec with bash. POSIX syntax only up here.
#  - macOS /bin/bash is 3.2 -> re-exec with Homebrew bash 4.3+ if installed.
if [ -z "${BASH_VERSION:-}" ]; then
    exec bash "$0" "$@"
fi
if [ "${BASH_VERSINFO[0]}" -lt 4 ] || \
   { [ "${BASH_VERSINFO[0]}" -eq 4 ] && [ "${BASH_VERSINFO[1]}" -lt 3 ]; }; then
    if [ -z "${NMAPRF_REEXEC:-}" ]; then
        for _b in /opt/homebrew/bin/bash /usr/local/bin/bash /opt/local/bin/bash; do
            if [ -x "${_b}" ]; then
                export NMAPRF_REEXEC=1
                exec "${_b}" "$0" "$@"
            fi
        done
    fi
    printf "NmapReconFlow requires bash 4.3+. Current: %s\n" "${BASH_VERSION:-unknown}" >&2
    printf "macOS users: brew install bash\n" >&2
    exit 1
fi

set -o pipefail
# Reports and logs can contain sensitive data.
umask 077

# Resolve our real location through symlinks (install.sh links
# /usr/local/bin/nmapReconFlow -> <prefix>/nmapReconFlow.sh) so lib/ is found.
_self="${BASH_SOURCE[0]}"
while [ -L "${_self}" ]; do
    _link="$(readlink "${_self}")"
    case "${_link}" in
        /*) _self="${_link}" ;;
        *)  _self="$(dirname "${_self}")/${_link}" ;;
    esac
done
SCRIPT_DIR="$(cd "$(dirname "${_self}")" && pwd -P)"
unset _self _link

for _lib in config timeout ui utils targets progress control scans recon report report_html export explore recover wizard campaign; do
    # shellcheck disable=SC1090
    source "${SCRIPT_DIR}/lib/${_lib}.sh" || {
        printf 'Could not load %s.sh. Check your installation.\n' "$_lib" >&2
        exit 2
    }
done

detect_platform
install_signal_handlers

elapsedStart="$(date +%s)"
REMOTE=false
AUTOPILOT=false
RESUME_SCAN=false
TARGETS_FILE=""
CLI_CONFIG=""
POSITIONAL=()
TOOL_MODE=""
EXPLORE_DIR=""
EXPORT_DIR=""
RECOVER_DIR=""
DIFF_OLD=""
DIFF_NEW=""
OUTPUTDIR_SET=false
SINGLE_TARGET_RUN=false
TARGET_LIST_LABEL=""
_targets_temp_file=""
_stdin_targets=""

# Remove temporary target-list files on every exit path.
_cleanup_target_files() {
    [ -n "${_stdin_targets:-}" ] && rm -f "${_stdin_targets}" 2>/dev/null
    [ -n "${_targets_temp_file:-}" ] && rm -f "${_targets_temp_file}" 2>/dev/null
    return 0
}
trap '_cleanup_target_files' EXIT

usage() {
    echo
    printf "${BOLD}${GREEN}NmapReconFlow v${NMAPRF_VERSION}${NC}\n"
    echo
    echo 'Try --sample for a short offline lesson. It needs no target or network access.'
    echo 'Follow-up suggestions are saved for review only.'
    printf "${GREEN}New here? Run ${NC}$(basename "$0") --wizard${GREEN} for guided setup, or read https://github.com/ahmadscience/NmapReconFlow${NC}\n\n"
    printf "${RED}Usage: $(basename "$0") -H/--host ${NC}<TARGET-IP>${RED} -t/--type ${NC}<TYPE>\n"
    printf "${RED}       $(basename "$0") -f/--file ${NC}<TARGETS-FILE>${RED} -t/--type ${NC}<TYPE>\n"
    printf "${RED}       $(basename "$0") --explore ${NC}<RESULTS-DIR> [VIEW]\n"
    printf "${RED}       $(basename "$0") --export ${NC}<RESULTS-DIR>\n"
    printf "${RED}       $(basename "$0") --diff ${NC}<OLD-DIR> <NEW-DIR>\n"
    printf "${YELLOW}\nRequired:\n"
    printf "${YELLOW}  -H, --host ${NC}<TARGET>       ${YELLOW}IP, hostname, IPv6, CIDR, or a comma/space list\n"
    printf "${YELLOW}  -f, --file ${NC}<FILE>         ${YELLOW}File with targets (newlines, commas or both; '-' = stdin)\n"
    printf "${YELLOW}  -t, --type ${NC}<TYPE>         ${YELLOW}Scan type (see below)\n"
    printf "${YELLOW}\nOptional:\n"
    printf "${YELLOW}  -a, --autopilot            ${NC}Run unattended, no prompts\n"
    printf "${YELLOW}  -d, --dns ${NC}<DNS>            ${YELLOW}Custom DNS server\n"
    printf "${YELLOW}  -o, --output ${NC}<DIR>         ${YELLOW}Output directory\n"
    printf "${YELLOW}  -s, --static-nmap ${NC}<PATH>   ${YELLOW}Path to static nmap binary\n"
    printf "${YELLOW}  -r, --remote               ${NC}Remote mode (limited scans)\n"
    printf "${YELLOW}  -c, --config ${NC}<FILE>        ${YELLOW}Config file path\n"
    printf "${YELLOW}  -P, --parallel ${NC}<N>         ${YELLOW}Campaign parallelism (default: 1)\n"
    printf "${YELLOW}  -x, --exclude ${NC}<FILE>       ${YELLOW}Never scan IPs/CIDRs/hosts listed in FILE (scope control)\n"
    printf "${YELLOW}  --resume                   ${NC}Show saved progress, then continue an interrupted scan\n"
    printf "${YELLOW}  --no-report                ${NC}Skip summary.md generation\n"
    printf "${YELLOW}  --no-exports               ${NC}Skip exports/ (CSV, URLs, host:port, port lists, merged XML)\n"
    printf "${YELLOW}  --format ${NC}<FORMAT>          ${YELLOW}Report format: markdown, json, or both (default: markdown)\n"
    printf "${YELLOW}  --dry-run                  ${NC}Preview settings offline without running tools\n"
    printf "${YELLOW}  --html                     ${NC}Also save an offline browser report with step outcomes\n"
    printf "${YELLOW}  --profile ${NC}<NAME>           ${YELLOW}Timing profile: stealth, normal, aggressive (default: normal)\n"
    printf "${YELLOW}  --per-port-dirs            ${NC}Group recon output under recon/<port>/ (AutoRecon-style)\n"
    printf "${YELLOW}  --no-color                 ${NC}Plain output (also: NO_COLOR=1; auto when not a terminal)\n"
    printf "${YELLOW}  -v, --version              ${NC}Print version\n"
    printf "${YELLOW}  -h, --help                 ${NC}Show this help\n"
    printf "${YELLOW}\nScan Types:\n"
    printf "${YELLOW}  Network  ${NC}Shows all live hosts in the host's network ${YELLOW}(~15 seconds)\n"
    printf "${YELLOW}  Port     ${NC}Shows all open ports ${YELLOW}(~15 seconds)\n"
    printf "${YELLOW}  Script   ${NC}Runs a script scan on found ports ${YELLOW}(~5 minutes)\n"
    printf "${YELLOW}  Full     ${NC}Full range port scan + script scan on new ports ${YELLOW}(~5-10 minutes)\n"
    printf "${YELLOW}  UDP      ${NC}Runs a UDP scan (requires root/sudo) ${YELLOW}(~5 minutes)\n"
    printf "${YELLOW}  Vulns    ${NC}Runs CVE scan and nmap Vulns scan ${YELLOW}(~5-15 minutes)\n"
    printf "${YELLOW}  Recon    ${NC}Saves follow-up suggestions for review only\n"
    printf "${YELLOW}  All      ${NC}Runs all scans ${YELLOW}(~20-30 minutes)\n"
    printf "${YELLOW}\nResults tools (no scanning, no nmap needed):\n"
    printf "${YELLOW}  --explore ${NC}<DIR> [VIEW]     ${YELLOW}Browse results (interactive menu on a terminal). Views:\n"
    printf "${NC}                             summary, hosts, ports [FILTER], services, urls, vulns,\n"
    printf "${NC}                             recon, show <FILE>, search <REGEX>, commands\n"
    printf "${YELLOW}  --export ${NC}<DIR>             ${YELLOW}(Re)build exports/ for a result or campaign directory\n"
    printf "${YELLOW}  --recover ${NC}<DIR>            ${YELLOW}Show saved progress and recoverable files (read-only)\n"
    printf "${YELLOW}  --diff ${NC}<OLD> <NEW>         ${YELLOW}Compare two runs: new/closed ports, changed services\n"
    printf "${NC}\n"
    printf "${YELLOW}Live controls (terminal, not autopilot): ${NC}p pause · c continue · 1/2/3 speed · ? help · q stop\n"
    printf "${NC}\n"
    exit "${1:-1}"
}

# Require a value for flags that take one (catches `-H` at the end of the line).
need_arg() {
    if [ -z "${2:-}" ] || [[ "${2}" == -* && "${2}" != "-" ]]; then
        printf "${RED}Option $1 requires a value.${NC}\n" >&2
        usage
    fi
}

# No arguments on an interactive terminal: guided setup for new users
# (non-interactive use without arguments still prints the usage text).
if [ $# -eq 0 ] && [ -t 0 ] && [ -t 1 ]; then
    run_wizard "${BASH_SOURCE[0]}"
fi

# The wizard builds a fresh argument list. Never silently drop safety flags.
original_argc=$#

# Parse flags
while [ $# -gt 0 ]; do
    key="$1"
    case "${key}" in
        -H|--host)
            need_arg "$1" "${2:-}"; HOST="$2"; shift; shift ;;
        -t|--type)
            need_arg "$1" "${2:-}"; TYPE="$2"; shift; shift ;;
        -d|--dns)
            need_arg "$1" "${2:-}"; DNS="$2"; shift; shift ;;
        -o|--output)
            need_arg "$1" "${2:-}"; OUTPUTDIR="$2"; OUTPUTDIR_SET=true; shift; shift ;;
        -s|--static-nmap)
            need_arg "$1" "${2:-}"; NMAPPATH="$2"; shift; shift ;;
        -r|--remote)
            REMOTE=true; shift ;;
        -a|--autopilot)
            AUTOPILOT=true; shift ;;
        -f|--file)
            need_arg "$1" "${2:-}"; TARGETS_FILE="$2"; shift; shift ;;
        -P|--parallel)
            need_arg "$1" "${2:-}"; CAMPAIGN_PARALLEL="$2"; shift; shift ;;
        -c|--config)
            if [[ -n "$CLI_CONFIG" ]]; then
                echo 'Choose only one config file.' >&2
                exit 2
            fi
            need_arg "$1" "${2:-}"; CLI_CONFIG="$2"; shift; shift ;;
        -x|--exclude)
            if [[ -n "${EXCLUDE_FILE:-}" && "$EXCLUDE_FILE" != "${2:-}" ]]; then
                echo 'Conflicting exclusion files. Keep one list that covers all exclusions.' >&2
                exit 2
            fi
            need_arg "$1" "${2:-}"; EXCLUDE_FILE="$2"; shift; shift ;;
        --no-report)
            GENERATE_REPORT=false; shift ;;
        --no-exports)
            GENERATE_EXPORTS=false; shift ;;
        --format)
            need_arg "$1" "${2:-}"; REPORT_FORMAT="$2"; shift; shift ;;
        --dry-run)
            DRY_RUN=true; shift ;;
        --resume)
            RESUME_SCAN=true; shift ;;
        --html)
            REPORT_HTML=true; shift ;;
        --brute|--nuclei|--screenshots)
            printf '%s has been retired. Follow-up commands are never executed.\n' "$1" >&2
            exit 2 ;;
        --profile)
            need_arg "$1" "${2:-}"; SCAN_PROFILE="$2"; shift; shift ;;
        --per-port-dirs)
            RECON_PER_PORT_DIRS=true; shift ;;
        --no-color)
            disable_colors; shift ;;
        --explore)
            need_arg "$1" "${2:-}"; TOOL_MODE="explore"; EXPLORE_DIR="$2"; shift; shift ;;
        --export)
            need_arg "$1" "${2:-}"; TOOL_MODE="export"; EXPORT_DIR="$2"; shift; shift ;;
        --recover)
            need_arg "$1" "${2:-}"; TOOL_MODE="recover"; RECOVER_DIR="$2"; shift; shift ;;
        --diff)
            need_arg "$1" "${2:-}"; need_arg "$1" "${3:-}"
            TOOL_MODE="diff"; DIFF_OLD="$2"; DIFF_NEW="$3"; shift 3 ;;
        -v|--version)
            echo "NmapReconFlow v${NMAPRF_VERSION}"; exit 0 ;;
        -h|--help)
            usage 0 ;;
        --sample)
            echo 'Use --sample alone for the offline lesson.' >&2
            exit 2 ;;
        --wizard)
            if (( original_argc != 1 )); then
                printf '%s\n' 'Use --wizard alone. It cannot preserve other options. Nothing was started.' >&2
                exit 2
            fi
            run_wizard "${BASH_SOURCE[0]}" ;;
        -*)
            printf 'Unknown option %s. See --help for supported options. Nothing was started.\n' "$1" >&2
            exit 2 ;;
        *)
            POSITIONAL+=("$1"); shift ;;
    esac
done
set -- "${POSITIONAL[@]}"

# Load configuration
load_config || exit 2

if [[ -n "$TOOL_MODE" && "$DRY_RUN" == true ]]; then
    echo 'Use preview and results commands separately. Nothing was changed.' >&2
    exit 2
fi

# Results tools: work on existing output, no scanning and no nmap required.
case "${TOOL_MODE}" in
    explore)
        explore_results "${EXPLORE_DIR}" "$@"
        exit $? ;;
    export)
        export_results_dir "${EXPORT_DIR}"
        exit $? ;;
    recover)
        recover_results "${RECOVER_DIR}"
        exit $? ;;
    diff)
        diff_results "${DIFF_OLD}" "${DIFF_NEW}"
        exit $? ;;
esac

# Legacy positional args
[ -z "${HOST}" ] && HOST="$1"
[ -z "${TYPE}" ] && TYPE="$2"

# Legacy type aliases
case "${TYPE}" in
    [Qq]uick) TYPE="Port" ;;
    [Bb]asic) TYPE="Script" ;;
esac

# -H can hold a pasted list. One entry keeps the single-target path; more
# entries become a target file and run as a campaign.
if [ -z "${TARGETS_FILE}" ] && [ -n "${HOST:-}" ]; then
    _h_entries=()
    while IFS= read -r _h_entry; do
        [ -n "${_h_entry}" ] && _h_entries+=("${_h_entry}")
    done < <(printf '%s\n' "${HOST}" | split_target_entries)
    if [ "${#_h_entries[@]}" -eq 1 ]; then
        HOST="${_h_entries[0]}"
    elif [ "${#_h_entries[@]}" -gt 1 ]; then
        _targets_temp_file="$(mktemp "${TMPDIR:-/tmp}/nmaprf_targets.XXXXXX")"
        printf '%s\n' "${_h_entries[@]}" > "${_targets_temp_file}"
        TARGETS_FILE="${_targets_temp_file}"
        TARGET_LIST_LABEL="command line (-H)"
    fi
    unset _h_entry
fi

if [[ -n "$EXCLUDE_FILE" && ( ! -f "$EXCLUDE_FILE" || ! -r "$EXCLUDE_FILE" ) ]]; then
    printf 'Cannot read exclusion file: %s\n' "$EXCLUDE_FILE" >&2
    exit 1
fi
# Absolute path: campaign workers cd into per-target directories.
[ -n "${EXCLUDE_FILE}" ] && EXCLUDE_FILE="$(cd "$(dirname "${EXCLUDE_FILE}")" && pwd -P)/$(basename "${EXCLUDE_FILE}")"

if ! load_exclusions; then
    echo 'The exclusion list has entries that cannot be enforced. Use IP addresses, CIDR ranges or host names. Nothing was started.' >&2
    exit 1
fi

if ! [[ "${CAMPAIGN_PARALLEL}" =~ ^[1-9][0-9]*$ ]]; then
    printf -- "${RED}--parallel must be a positive integer (got '${CAMPAIGN_PARALLEL}').${NC}\n" >&2
    exit 1
fi

# Stop before DNS, ping, external programs, output creation and notifications.
if [[ "$DRY_RUN" == true ]]; then
    if ! is_valid_scan_type "$TYPE" || [[ -z "$HOST" && -z "$TARGETS_FILE" ]]; then
        echo 'Preview needs a target or list and a valid scan type. See --help.' >&2
        exit 2
    fi
    printf 'Offline preview. No network requests or output files.\n'
    printf 'Type: %q\nInput: %q\nExclusions: %q\n' "$TYPE" "${HOST:-$TARGETS_FILE}" "${EXCLUDE_FILE:-none}"
    printf 'Reports: %s  Exports: %s\n' "$GENERATE_REPORT" "$GENERATE_EXPORTS"
    if ! dry_run_target_summary "${HOST:-}" "${TARGETS_FILE:-}"; then
        echo 'Preview stopped: no usable target was found. Read the reasons above.' >&2
        exit 2
    fi
    printf 'This preview checks target format only. It does not resolve names, verify permissions or create files.\n'
    exit 0
fi

# Set DNS
detect_dns_server

# Excluded hostnames also exclude the addresses they point to now.
resolve_exclusions

# Set output dir
[ -z "${OUTPUTDIR:-}" ] && OUTPUTDIR="${HOST:-campaign}"

# Detect nmap binary
detect_nmap_binary

# Run one phase unless --resume says it already finished.
run_phase() {
    local phase="$1" fn="$2"
    if $RESUME_SCAN && is_phase_completed "${phase}"; then
        skip_phase "${phase}" "resumed"
        return 0
    fi
    start_phase "${phase}"
    "${fn}" "${HOST}"
    end_phase "${phase}" $?
}

# Full pipeline for one target, run from inside its output directory. Defined
# before campaign dispatch: campaign workers call it too.
main() {
    # Traps are reset in subshells (campaign workers); re-arm so Ctrl+C or
    # TERM kills this target's tool process groups.
    install_signal_handlers

    # A hostname can point to an excluded address. Single targets were
    # checked before the output folder was created.
    local excludedAddress
    if [ "${SINGLE_TARGET_RUN:-false}" != "true" ] && excludedAddress="$(excluded_address_of "${HOST}")"; then
        printf '%s resolves to %s, which is on your exclusion list. Not scanned.\n' "${HOST}" "${excludedAddress}"
        return 1
    fi

    assignPorts "${HOST}"
    init_phases "${TYPE}"

    if $RESUME_SCAN; then
        load_phase_state
        # The single-target confirmation runs before the output folder and
        # run log exist, so declining changes nothing. Campaign workers only
        # show the per-target preview.
        if [ "${SINGLE_TARGET_RUN:-false}" != "true" ] && \
           { [ -f ".nmapReconFlow.events" ] || [ -f ".nmapReconFlow.state" ]; }; then
            resume_preview "."
        fi
    fi

    progress_init_run
    control_init
    header

    case "${TYPE}" in
        [Nn]etwork)
            run_phase "Network" networkScan
            ;;
        [Pp]ort)
            run_phase "Port" portScan
            ;;
        [Ss]cript)
            [ -f "nmap/Port_${HOST}.nmap" ] || run_phase "Port" portScan
            run_phase "Script" scriptScan
            ;;
        [Ff]ull)
            run_phase "Full" fullScan
            run_phase "Service" serviceScan
            ;;
        [Uu][Dd][Pp])
            run_phase "UDP" UDPScan
            run_phase "UDP_Service" udpServiceScan
            ;;
        [Vv]ulns)
            [ -f "nmap/Port_${HOST}.nmap" ] || run_phase "Port" portScan
            run_phase "Vulns" vulnsScan
            ;;
        [Rr]econ)
            [ -f "nmap/Port_${HOST}.nmap" ] || run_phase "Port" portScan
            [ -f "nmap/Script_${HOST}.nmap" ] || run_phase "Script" scriptScan
            run_phase "Recon" recon
            ;;
        [Aa]ll)
            run_phase "Port" portScan
            run_phase "Script" scriptScan
            run_phase "Full" fullScan
            run_phase "Service" serviceScan
            run_phase "UDP" UDPScan
            run_phase "UDP_Service" udpServiceScan
            run_phase "Vulns" vulnsScan
            run_phase "Recon" recon
            ;;
    esac

    footer
    local failedOutput=false failedSteps
    generate_report "${HOST}" || failedOutput=true
    if [ "${GENERATE_EXPORTS}" = "true" ] && ! ${DRY_RUN}; then
        generate_exports "${HOST}" || failedOutput=true
    fi
    progress_finish_run
    control_shutdown

    # Skipped steps are not failures: the report explains why they did not run.
    failedSteps="$(failed_phases)"
    if [ -n "${failedSteps}" ]; then
        printf 'Finished with failed or timed out steps: %s. Exit code 1.\n' "${failedSteps}"
        return 1
    fi
    if ${failedOutput}; then
        printf 'The scan finished, but a report or export could not be saved. Exit code 1.\n'
        return 1
    fi
    return 0
}

# Campaign output root: -o DIR if given, else the current directory.
CAMPAIGN_ROOT="."
${OUTPUTDIR_SET} && CAMPAIGN_ROOT="${OUTPUTDIR}"

# `-f -`: read targets from stdin, e.g. `echo 10.0.0.1 | nmapReconFlow.sh -f - -t Port`
# or `cat scope.txt | ...`. Copied to a temp file first (stdin is then free
# for input, and campaign workers can re-read it).
if [ "${TARGETS_FILE}" = "-" ]; then
    _stdin_targets="$(mktemp "${TMPDIR:-/tmp}/nmaprf_stdin.XXXXXX")"
    cat > "${_stdin_targets}"
    TARGETS_FILE="${_stdin_targets}"
    TARGET_LIST_LABEL="standard input"
    # Stdin was a pipe: there is nobody to answer prompts.
    AUTOPILOT=true
fi

# Campaign mode
if [ -n "${TARGETS_FILE}" ]; then
    if [ -z "${TYPE}" ]; then
        printf "${RED}Scan type is required. Use -t/--type <TYPE>\n${NC}"
        usage
    fi
    if is_valid_scan_type "${TYPE}"; then
        run_campaign "${TARGETS_FILE}"
        exit $?
    else
        printf "${RED}Invalid scan type: ${TYPE}\n${NC}"
        usage
    fi
fi

# Single target mode - validate args
if [ -z "${TYPE}" ] || [ -z "${HOST}" ]; then
    usage
fi

# CIDR range: expand into a campaign of individual hosts
if is_cidr "${HOST}"; then
    if ! is_valid_scan_type "${TYPE}"; then
        printf "${RED}Invalid scan type: ${TYPE}\n${NC}"
        usage
    fi
    if $REMOTE; then
        printf "${RED}\nCIDR expansion needs nmap (not available in Remote mode).\n${NC}"
        exit 1
    fi
    _targets_temp_file="$(mktemp "${TMPDIR:-/tmp}/nmaprf_targets.XXXXXX")"
    printf '%s\n' "${HOST}" > "${_targets_temp_file}"
    TARGET_LIST_LABEL="${HOST} (range)"
    run_campaign "${_targets_temp_file}"
    exit $?
fi

# Validate host format (IPv4, IPv6, hostname or CIDR).
# [::1] is accepted and normalized so nmap never receives the brackets.
HOST="$(target_normalize_entry "${HOST}")"
_target_reason="$(target_reject_reason "${HOST}" "-H")"
if [ -n "${_target_reason}" ]; then
    printf '%b%s%b\n' "${RED}" "Invalid target: ${HOST}" "${NC}" >&2
    printf '%s\n' "${_target_reason}" >&2
    printf '%s\n' 'Examples: 10.10.10.5, example.com, 10.0.0.0/24, or a file with -f.' >&2
    exit 1
fi

if is_excluded "${HOST}"; then
    printf "${RED}\n${HOST} is listed in the exclude file (${EXCLUDE_FILE}); refusing to scan.\n${NC}"
    exit 1
fi
if _excluded_address="$(excluded_address_of "${HOST}")"; then
    printf '%s resolves to %s, which is on your exclusion list (%s). Nothing was scanned.\n' \
        "${HOST}" "${_excluded_address}" "${EXCLUDE_FILE}" >&2
    exit 1
fi

# Validate scan type
if ! is_valid_scan_type "${TYPE}"; then
    printf "${RED}\nInvalid Type!\n${NC}"
    usage
fi

SINGLE_TARGET_RUN=true

# Ask before creating the output folder or the run log. Declining --resume
# must leave an existing result folder byte-for-byte unchanged.
if $RESUME_SCAN; then
    if ! resume_confirm "${OUTPUTDIR}"; then
        printf 'Nothing new was started. Existing files are unchanged.\n'
        exit 2
    fi
fi

mkdir -p "${OUTPUTDIR}" && cd "${OUTPUTDIR}" && mkdir -p nmap/ || usage

# main runs in THIS shell (not a pipeline subshell) so its CHILD_PIDS are
# visible to our INT/TERM trap; output is mirrored to the run log via tee.
main > >(tee "nmapReconFlow_${HOST}_${TYPE}.txt")
_rc=$?
# Let tee flush before we print anything else (bash 4.4+ can wait on it).
_tee_pid=$!
wait "${_tee_pid}" 2>/dev/null || true

_outcome="complete"
[ "${_rc}" -eq 0 ] || _outcome="finished with errors"
send_notification "NmapReconFlow: ${TYPE} scan of ${HOST} ${_outcome}. Results in ${OUTPUTDIR}/"
exit ${_rc}
