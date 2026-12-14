#!/usr/bin/env bash
# NmapReconFlow - Timeout management and signal handling

declare -A CHILD_PIDS=()
# Scan process groups that a pause may stop. The watchdog and key reader are
# deliberately not here, so they keep running while a scan is frozen.
declare -A CONTROL_PIDS=()
_CLEANUP_RUNNING=false

_kill_tree() {
    local pid="$1"
    local sig="${2:-TERM}"
    kill -0 "$pid" 2>/dev/null || return 0
    # Kill the process group if possible, fall back to single PID
    kill -"$sig" -- -"$pid" 2>/dev/null || kill -"$sig" "$pid" 2>/dev/null || true
}

# Start "$@" in the background as the leader of a new process group, so the
# whole tree (e.g. nmap NSE helpers, ffuf workers, `tool | tee`) can be killed
# with one group signal. Sets SPAWNED_PID. Must be called directly (not inside
# $(...)) so the job is a child of the current shell. Redirections given to
# this function apply to the spawned command.
#   1. perl setpgrp(): new group, SAME session/controlling tty, so a cached
#      `sudo -v` ticket keeps working (UDP scans). perl is on macOS and
#      Essential (perl-base) on Debian/Ubuntu/Kali.
#   2. util-linux setsid: new session (drops the tty) - fine for recon tools.
#   3. plain background job: single-PID kill fallback.
_spawn_group() {
    if command -v perl >/dev/null 2>&1; then
        perl -e 'setpgrp(0, 0); exec { $ARGV[0] } @ARGV or die "exec $ARGV[0]: $!\n"' "$@" &
    elif command -v setsid >/dev/null 2>&1; then
        setsid "$@" &
    else
        "$@" &
    fi
    SPAWNED_PID=$!
}

# True while the process exists and is not a zombie. A zombie is finished;
# waiting for it again only happens after wait() has collected its status.
_control_child_running() {
    local pid="$1" state
    state="$(ps -o stat= -p "$pid" 2>/dev/null | tr -d '[:space:]')"
    if [ -n "$state" ]; then
        case "$state" in
            Z*) return 1 ;;
            *)  return 0 ;;
        esac
    fi
    kill -0 "$pid" 2>/dev/null
}

# Run a command with a wall-clock timeout
# Returns: 0 on success, 124 on timeout, or the command's exit code
run_with_timeout() {
    local timeout_secs="$1"
    local label="$2"
    shift 2

    if ! [[ "${timeout_secs}" =~ ^[0-9]+$ ]] || [ "$timeout_secs" -le 0 ]; then
        "$@"
        return $?
    fi

    _spawn_group "$@"
    local child_pid="${SPAWNED_PID}"
    CHILD_PIDS["$child_pid"]=1
    CONTROL_PIDS["$child_pid"]=1

    # Watchdog. Its idle sleep runs as a tracked child that is killed with the
    # watchdog (an orphaned `sleep N` would linger for N seconds), and its
    # stdout is detached so it never holds the run-log pipe (tee) open.
    # With live controls, paused seconds do not count toward the timeout.
    (
        _wd_sleep=""
        trap 'kill "${_wd_sleep}" 2>/dev/null; exit 0' TERM
        if ${CONTROL_ACTIVE:-false}; then
            _wd_remaining="$timeout_secs"
            while [ "$_wd_remaining" -gt 0 ]; do
                sleep 1 &
                _wd_sleep=$!
                wait "$_wd_sleep"
                _control_child_running "$child_pid" || exit 0
                [ "$(cat "${CONTROL_RUN_FILE:-/nonexistent}" 2>/dev/null)" = "paused" ] && continue
                _wd_remaining=$((_wd_remaining - 1))
            done
        else
            sleep "$timeout_secs" &
            _wd_sleep=$!
            wait "$_wd_sleep"
        fi
        if kill -0 "$child_pid" 2>/dev/null; then
            log_warning "${label} exceeded timeout (${timeout_secs}s). Sending SIGTERM..."
            _kill_tree "$child_pid" TERM
            sleep 5
            if kill -0 "$child_pid" 2>/dev/null; then
                log_warning "${label} did not respond to SIGTERM. Sending SIGKILL..."
                _kill_tree "$child_pid" KILL
            fi
        fi
    ) >/dev/null &
    local watchdog_pid=$!
    CHILD_PIDS["$watchdog_pid"]=1

    if ${CONTROL_ACTIVE:-false}; then
        _control_start_reader
        while _control_child_running "$child_pid"; do
            control_poll
            control_wait_if_paused
            sleep 1
        done
        _control_stop_reader
    fi

    wait "$child_pid" 2>/dev/null
    local exit_code=$?

    kill "$watchdog_pid" 2>/dev/null
    wait "$watchdog_pid" 2>/dev/null

    unset 'CHILD_PIDS[$watchdog_pid]'
    unset 'CHILD_PIDS[$child_pid]'
    unset 'CONTROL_PIDS[$child_pid]'

    if [ $exit_code -eq 137 ] || [ $exit_code -eq 143 ]; then
        log_warning "${label} was killed after ${timeout_secs}s timeout"
        return 124
    fi
    return $exit_code
}

# Stop the run without deleting evidence. Keeps partial scan files and writes
# a progress snapshot so the user can see what was saved.
#   $1 exit code (default 130)
#   $2 reason shown to the user
cleanup_and_exit() {
    local exit_code="${1:-130}"
    local reason="${2:-Interrupted}"
    $_CLEANUP_RUNNING && return
    _CLEANUP_RUNNING=true

    printf '\n%b%s. Stopping background processes...%b\n' "${RED}" "$reason" "${NC}" >&2
    local pid
    for pid in "${!CHILD_PIDS[@]}"; do
        _kill_tree "$pid" TERM
    done
    sleep 2
    for pid in "${!CHILD_PIDS[@]}"; do
        _kill_tree "$pid" KILL
    done
    rm -f nmap/*.tmp 2>/dev/null
    if declare -F progress_snapshot >/dev/null 2>&1; then
        progress_event run stop "reason=${reason}"
        progress_snapshot stopped
    fi
    if declare -F control_shutdown >/dev/null 2>&1; then
        control_shutdown
    fi
    printf '%s\n' 'Cleanup complete. The current step did not finish.' >&2
    printf 'Saved files were not deleted. Read %s/progress.md or run: nmapReconFlow.sh --recover %s\n' \
        "$PWD" "$PWD" >&2
    exit "$exit_code"
}

# Bash resets caught traps in subshells (pipelines, ( ... ), campaign workers),
# so every shell that tracks CHILD_PIDS must call this itself.
install_signal_handlers() {
    _CLEANUP_RUNNING=false
    trap 'cleanup_and_exit' INT TERM HUP
}
