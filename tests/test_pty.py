#!/usr/bin/env python3
"""Real-terminal checks for NmapReconFlow.

The prompts and live controls read /dev/tty, so a pipe is not enough.  Every
case here runs the real script under a pseudo-terminal.  Only 127.0.0.1 is
scanned; raw nmap files are never deleted.

Run directly or from tests/e2e.sh:

    python3 -I tests/test_pty.py
"""

import fcntl
import http.server
import os
import pty
import re
import select
import shutil
import signal
import socketserver
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "nmapReconFlow.sh"
HOST = "127.0.0.1"
PORT = str(8000)

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def fail(message):
    raise AssertionError(message)


def require(ok, message):
    if not ok:
        fail(message)


def clean(data):
    return ANSI.sub("", data.decode("utf-8", "replace")).replace("\r", "")


def find_bash():
    candidates = [
        "/opt/homebrew/bin/bash",
        "/usr/local/bin/bash",
        shutil.which("bash"),
        "/bin/bash",
    ]
    for path in candidates:
        if not path or not os.access(path, os.X_OK):
            continue
        try:
            out = subprocess.run(
                [path, "-c", 'printf "%s.%s" "${BASH_VERSINFO[0]}" "${BASH_VERSINFO[1]}"'],
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout
            major, minor = (int(part) for part in out.split("."))
        except Exception:
            continue
        if (major, minor) >= (4, 3):
            return path
    raise RuntimeError("bash 4.3 or newer was not found")


BASH = find_bash()


def exit_code(status):
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return 1


class Session:
    """The script on a real pseudo-terminal, with a drained output buffer."""

    def __init__(self, args, cwd, env):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                os.chdir(cwd)
                os.execve(BASH, [BASH, str(SCRIPT), *args], env)
            finally:
                os._exit(127)
        try:
            fcntl.ioctl(
                self.fd,
                termios.TIOCSWINSZ,
                struct.pack("HHHH", 40, 120, 0, 0),
            )
        except OSError:
            pass
        self.buf = b""
        self.output = ""
        self.code = None

    def _read(self, wait):
        ready, _, _ = select.select([self.fd], [], [], wait)
        if not ready:
            return b""
        try:
            return os.read(self.fd, 65536)
        except OSError:
            return b""

    def pump(self):
        while True:
            data = self._read(0)
            if not data:
                break
            self.buf += data
        self.output = clean(self.buf)

    def _reap(self):
        if self.code is not None:
            return self.code
        pid, status = os.waitpid(self.pid, os.WNOHANG)
        if pid:
            self.code = exit_code(status)
        return self.code

    def until(self, needle, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.pump()
            if needle in self.output:
                return self.output
            if self._reap() is not None:
                self.pump()
                fail(
                    "process exited %s before %r\n%s"
                    % (self.code, needle, self.output[-4000:])
                )
            time.sleep(0.05)
        fail("timeout waiting for %r\n%s" % (needle, self.output[-6000:]))

    def send(self, data):
        os.write(self.fd, data.encode() if isinstance(data, str) else data)

    def wait(self, timeout=60):
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.pump()
            code = self._reap()
            if code is not None:
                self.pump()
                return code
            time.sleep(0.05)
        fail("process did not exit in %ss\n%s" % (timeout, self.output[-6000:]))

    def close(self):
        try:
            if self.code is None:
                try:
                    os.write(self.fd, b"q")
                except OSError:
                    pass
                time.sleep(0.3)
                try:
                    os.killpg(self.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                for _ in range(50):
                    self.pump()
                    if self._reap() is not None:
                        break
                    time.sleep(0.1)
                if self.code is None:
                    try:
                        os.killpg(self.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    try:
                        os.waitpid(self.pid, 0)
                    except ChildProcessError:
                        pass
                    self.code = -1
        finally:
            try:
                os.close(self.fd)
            except OSError:
                pass


def ps_lines():
    out = subprocess.run(
        ["ps", "-Ao", "pid=,pgid=,stat=,args="],
        capture_output=True,
        text=True,
        timeout=10,
    ).stdout
    return out.splitlines()


def nmap_processes(marker):
    found = []
    for line in ps_lines():
        parts = line.split(None, 3)
        if len(parts) < 4:
            continue
        pid, pgid, state, args = parts
        if marker not in args:
            continue
        if os.path.basename(args.split()[0]) != "nmap":
            continue
        found.append((int(pid), int(pgid), state, args))
    return found


def wait_nmap(marker, timeout=30, session=None):
    deadline = time.time() + timeout
    while time.time() < deadline:
        found = nmap_processes(marker)
        if found:
            return found[0]
        if session is not None:
            session.pump()
            code = session._reap()
            if code is not None:
                fail(
                    "script exited %s before nmap %r\n%s"
                    % (code, marker, session.output[-7000:])
                )
        time.sleep(0.05)
    tail = session.output[-7000:] if session is not None else ""
    fail("no nmap process with %r appeared in %ss\n%s" % (marker, timeout, tail))


def wait_nmap_stat(pid, stopped, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        state = subprocess.run(
            ["ps", "-o", "stat=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout.strip()
        if not state:
            fail("nmap process %s exited while waiting for a state" % pid)
        if state.startswith("T") == stopped:
            return state
        time.sleep(0.05)
    fail("nmap process %s did not reach stopped=%s in %ss" % (pid, stopped, timeout))


def wait_file(path, needle, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            if needle in text:
                return text
        time.sleep(0.05)
    text = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else "<missing>"
    fail("timeout waiting for %r in %s\n%s" % (needle, path, text[-4000:]))


def records(out):
    return {
        "events": (out / ".nmapReconFlow.events").read_text(encoding="utf-8", errors="replace"),
        "state": (out / ".nmapReconFlow.state").read_text(encoding="utf-8", errors="replace"),
        "progress": (out / "progress.md").read_text(encoding="utf-8", errors="replace"),
    }


def snapshot(root):
    return {
        str(path.relative_to(root)): (path.read_bytes(), path.stat().st_mtime_ns)
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def quiet_server():
    class Handler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

        def handle_error(self, request, client_address):
            if isinstance(sys.exc_info()[1], ConnectionResetError):
                return
            super().handle_error(request, client_address)

    try:
        httpd = Server((HOST, int(PORT)), Handler)
    except OSError:
        return None
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def pty_env(work):
    home = work / "home"
    home.mkdir(exist_ok=True)
    env = os.environ.copy()
    env.pop("NMAPRF_REEXEC", None)
    env.pop("NMAPRF_CONFIG", None)
    env["HOME"] = str(home)
    env["TERM"] = "xterm-256color"
    env["LIVE_CONTROLS"] = "true"
    return env


def target_list(work):
    path = work / "targets.txt"
    path.write_text(
        "# mixed list: one bad entry and one duplicate\n"
        f"{HOST}\n"
        "10.0.0.999\n"
        f"{HOST}\n",
        encoding="utf-8",
    )
    return path


def campaign_accept(work, env, targets):
    out = work / "campaign-accept"
    session = Session(
        [
            "-f", str(targets),
            "-t", "Port",
            "--no-report",
            "--no-exports",
            "-o", str(out),
        ],
        work,
        env,
    )
    try:
        text = session.until("Continue with 1 target? [Y/n]", 30)
        require("Target list:" in text, "campaign preview did not appear:\n" + text[-3000:])
        require("Entries read: 3" in text, "campaign preview did not count the entries")
        require("Rejected: 1" in text, "campaign preview did not show the rejected entry")
        require("Duplicates removed: 1" in text, "campaign preview did not count the duplicate")
        session.send("y\n")
        session.until("=== Campaign: Target 1/1", 30)
        session.until("=== Campaign Complete ===", 120)
        code = session.wait(120)
        require(code == 0, "campaign accept exited %s\n%s" % (code, session.output[-5000:]))
        folders = sorted(out.glob("campaign_*"))
        require(len(folders) == 1, "expected one campaign folder, found %s" % folders)
        target = folders[0] / HOST
        require(
            (target / "nmap" / ("Port_%s.nmap" % HOST)).is_file(),
            "accepted campaign did not leave the Port nmap file",
        )
        return folders[0], target
    finally:
        session.close()


def campaign_decline(work, env, targets):
    out = work / "campaign-decline"
    session = Session(
        [
            "-f", str(targets),
            "-t", "Port",
            "--no-report",
            "--no-exports",
            "-o", str(out),
        ],
        work,
        env,
    )
    try:
        session.until("Continue with 1 target? [Y/n]", 30)
        session.send("n\n")
        code = session.wait(20)
        require(code == 2, "campaign decline should exit 2, got %s\n%s" % (code, session.output[-3000:]))
        require(
            "Stopped. Nothing was scanned." in session.output,
            "campaign decline did not print the stop message",
        )
        require(
            not list(out.glob("campaign_*")),
            "campaign decline left a campaign folder behind",
        )
    finally:
        session.close()


def campaign_no_targets(work, env):
    cases = {
        "empty": "",
        "bad": "10.0.0.999\n",
    }
    for name, content in cases.items():
        path = work / ("%s.txt" % name)
        path.write_text(content, encoding="utf-8")
        out = work / ("campaign-%s" % name)
        session = Session(
            [
                "-f", str(path),
                "-t", "Port",
                "--no-report",
                "--no-exports",
                "-o", str(out),
            ],
            work,
            env,
        )
        try:
            code = session.wait(20)
            require(
                code == 1,
                "%s target list should exit 1, got %s\n%s" % (name, code, session.output[-3000:]),
            )
            require(
                not list(out.glob("campaign_*")),
                "%s target list left a campaign folder behind" % name,
            )
        finally:
            session.close()
    bad_out = work / "campaign-bad"
    # The bad case is checked above by exit code; keep one explicit wording check.
    # (The early return happens before any prompt.)
    require(not bad_out.exists() or not list(bad_out.glob("campaign_*")), "bad list created files")


def resume_prompt(work, env, target):
    before = snapshot(target)
    decline = Session(
        [
            "-H", HOST,
            "-t", "Port",
            "--resume",
            "--no-report",
            "--no-exports",
            "-o", str(target),
        ],
        work,
        env,
    )
    try:
        decline.until("Earlier progress found.", 20)
        decline.until("Continue this run? [y/N]", 20)
        decline.send("n\n")
        code = decline.wait(20)
        require(code == 2, "resume decline should exit 2, got %s\n%s" % (code, decline.output[-3000:]))
    finally:
        decline.close()
    after = snapshot(target)
    require(before == after, "resume decline changed the result folder")

    accept = Session(
        [
            "-H", HOST,
            "-t", "Port",
            "--resume",
            "--no-report",
            "--no-exports",
            "-o", str(target),
        ],
        work,
        env,
    )
    try:
        accept.until("Earlier progress found.", 20)
        accept.until("Continue this run? [y/N]", 20)
        accept.send("y\n")
        code = accept.wait(90)
        require(code == 0, "resume accept exited %s\n%s" % (code, accept.output[-5000:]))
        require(
            "Steps that will run again: none. Finished steps are reused." in accept.output,
            "resume preview did not show that finished steps are reused",
        )
        require((target / "progress.md").is_file(), "resume accept did not refresh progress.md")
    finally:
        accept.close()


def live_controls(work, env):
    out = work / "controls"
    session = Session(
        [
            "-H", HOST,
            "-t", "Script",
            "--profile", "normal",
            "--no-report",
            "--no-exports",
            "-o", str(out),
        ],
        work,
        env,
    )
    try:
        session.until("Live controls: p pause", 30)
        session.until("Starting Port Scan", 30)
        port_pid, port_pgid, _, port_args = wait_nmap(
            "nmap/Port_%s.nmap" % HOST, 30, session
        )
        require("nmap" in port_args, "Port scan command was not found in ps")
        require(
            "-T3" in port_args
            and "--max-rate 120" in port_args
            and "--max-scan-delay 50ms" in port_args,
            "Port scan did not use the test timing knobs: %s" % port_args,
        )

        # Pause: the whole nmap process group stops.
        session.send("p")
        session.until("State: Paused at", 10)
        wait_nmap_stat(port_pid, stopped=True, timeout=10)
        state_file = out / ".nmapReconFlow.state"
        events_file = out / ".nmapReconFlow.events"
        progress_file = out / "progress.md"
        wait_file(events_file, "|run|pause|", 10)
        wait_file(state_file, "control=pause", 10)
        wait_file(progress_file, "State: paused", 10)
        wait_file(progress_file, "pause (", 10)

        # Continue.
        session.send("c")
        session.until("State: Running.", 10)
        wait_nmap_stat(port_pid, stopped=False, timeout=10)
        wait_file(events_file, "|run|resume|", 10)
        wait_file(state_file, "control=resume", 10)
        wait_file(progress_file, "State: running", 10)
        wait_file(progress_file, "resume (", 10)

        # Every speed key is read. A speed change updates the next step, not
        # the running one.
        session.send("1")
        session.until("Speed: normal -> stealth", 10)
        wait_file(events_file, "|run|speed|from=normal;to=stealth", 10)
        session.send("2")
        session.until("Speed: stealth -> normal", 10)
        wait_file(events_file, "|run|speed|from=stealth;to=normal", 10)
        session.send("3")
        session.until("Speed: normal -> aggressive", 10)
        wait_file(events_file, "|run|speed|from=normal;to=aggressive", 10)
        wait_file(state_file, "control=speed", 10)
        wait_file(progress_file, "speed (", 10)
        current = nmap_processes("nmap/Port_%s.nmap" % HOST)
        if current:
            require(
                "-T3" in current[0][3] and "--max-rate 120" in current[0][3],
                "speed change altered the running Port step",
            )

        # Help.
        session.send("?")
        session.until("p  pause: freeze the current scan", 10)
        session.until("3  aggressive: about 5000 packets/s", 10)
        session.until("q  stop this run", 10)
        session.until("A speed change takes effect at the next scan step.", 10)

        # The Script step is the next nmap command and uses the new speed.
        script_pid, _, _, script_args = wait_nmap("nmap/Script_%s.nmap" % HOST, 150, session)
        require("-T5" in script_args, "next nmap step did not get -T5: %s" % script_args)
        require("--max-rate 5000" in script_args, "next nmap step did not get the new rate")
        require("--max-retries 1" in script_args, "next nmap step did not get the new retries")
        require("--max-scan-delay 5ms" in script_args, "next nmap step did not get the new delay")

        # Stop cleanly and keep the files.
        session.send("q")
        code = session.wait(30)
        require(code == 130, "q should exit 130, got %s\n%s" % (code, session.output[-4000:]))
        require("Stopped by you" in session.output, "q did not print the stop message")
        for _ in range(50):
            if not nmap_processes("nmap/Script_%s.nmap" % HOST):
                break
            time.sleep(0.1)
        require(
            not nmap_processes("nmap/Script_%s.nmap" % HOST),
            "q left the Script nmap process running",
        )

        data = records(out)
        require("|run|stop|" in data["events"], "stop missing from events")
        require("control=stop" in data["state"], "stop missing from state")
        require("State: stopped" in data["progress"], "stop missing from progress.md")
        require("stop (" in data["progress"], "stop missing from the control history")
        require(
            re.search(r"^(Port|Script)=running$", data["state"], re.MULTILINE),
            "the state file has no running step after q",
        )
        require(
            "Started, no finish recorded" in data["progress"],
            "progress.md does not mark the unfinished step",
        )
        require(
            (out / "nmap" / ("Port_%s.nmap" % HOST)).is_file(),
            "q removed the Port nmap file",
        )
        require(
            (out / "nmap" / ("Script_%s.nmap" % HOST)).is_file(),
            "q removed the Script nmap file",
        )
        for path in (progress_file, state_file, events_file):
            require(
                path.stat().st_mode & 0o077 == 0,
                "%s is readable by other users (mode %o)" % (path, path.stat().st_mode & 0o777),
            )
        require(
            (out / "nmap").stat().st_mode & 0o077 == 0,
            "nmap folder is readable by other users",
        )
        require(script_pid > 0, "Script nmap process was not seen")
    finally:
        session.close()


def main():
    print("pty: bash %s" % BASH)
    if subprocess.run(["nmap", "--version"], capture_output=True).returncode != 0:
        print("SKIP - nmap is not installed")
        return 0
    work = Path(tempfile.mkdtemp(prefix="nmapreconflow_pty_"))
    server = quiet_server()
    checks = []
    try:
        env = pty_env(work)
        targets = target_list(work)
        folder = target = None

        def check(name, fn):
            try:
                result = fn()
            except Exception as exc:
                checks.append((name, False))
                print("FAIL - %s" % name)
                print("       " + str(exc).replace("\n", "\n       "))
            else:
                checks.append((name, True))
                print("ok   - %s" % name)
                return result

        folder, target = check(
            "campaign prompt: accept runs the target",
            lambda: campaign_accept(work, env, targets),
        ) or (None, None)
        check(
            "campaign prompt: decline exits 2 and creates no folder",
            lambda: campaign_decline(work, env, targets),
        )
        check(
            "campaign prompt: empty or unusable list exits 1",
            lambda: campaign_no_targets(work, env),
        )
        if target is None:
            fail("campaign accept failed, so the resume and control checks cannot run")
        check(
            "resume prompt: N leaves the folder unchanged, y proceeds",
            lambda: resume_prompt(work, env, target),
        )
        controls_env = dict(env)
        # The pty test must see the pause before this step ends. Keep the
        # normal profile but use a documented, slower test-only rate.
        controls_env["NMAP_TIMING"] = "3"
        controls_env["NMAP_MAX_RATE"] = "120"
        controls_env["NMAP_MAX_SCAN_DELAY"] = "50"
        check(
            "live controls: p/c/1/2/3/?/q and their records",
            lambda: live_controls(work, controls_env),
        )
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        shutil.rmtree(work, ignore_errors=True)

    passed = sum(1 for _, ok in checks if ok)
    failed = len(checks) - passed
    print("pty: %d passed, %d failed" % (passed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
