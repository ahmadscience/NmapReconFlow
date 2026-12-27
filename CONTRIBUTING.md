# Contributing Guidelines

NmapReconFlow is a **bash 4.3+** tool (not POSIX `sh`) that must keep working on
**macOS, Kali, Debian and Ubuntu**. Pull requests are welcome; CI must be green on
all four platforms before merge.

For a first contribution or a handoff after interrupted work, start with the
[offline QA checklist and coverage gaps](docs/QA-3.0.0-dev.md#start-here-or-resume-after-an-interruption).
It includes the tested revision, expected results and how to record a failure.

## Project layout

```
nmapReconFlow.sh        Entry point: bash re-exec guard, arg parsing, dispatch, main()
lib/config.sh           Platform/distro detection, config + defaults, profiles, path helpers
lib/timeout.sh          run_with_timeout(), _spawn_group(), signal handling
lib/ui.sh               Colors, dashboard, nmap progress bar, logging, notifications
lib/utils.sh            Target validation (IPv4/IPv6/hostname/CIDR), exclusions, ports
lib/targets.sh          List input and preview
lib/progress.sh         Saved snapshots and event history
lib/recover.sh          Read-only recovery reports and resume preview
lib/control.sh          Terminal control state
lib/scans.sh            nmap scan phases
lib/recon.sh            Review-only recommendations
lib/report.sh           collect_scan_data(), summary.md / summary.json
lib/report_html.sh      Offline summary.html layout and text escaping
lib/export.sh           exports/ (CSV, JSONL, URLs, host:port, merged XML/gnmap)
lib/explore.sh          --explore views and --diff
lib/wizard.sh           --wizard guided setup (also runs with no args on a terminal)
lib/campaign.sh         Multi-target campaigns
tools/preserve_reports.py  Offline text preservation helper
tests/run_tests.sh      Unit tests (TAP), sources tests/test_*.sh
tests/e2e.sh            End-to-end: real nmap scans of a local web server
docs/                   User documentation
```

## Running the tests

```bash
bash tests/run_tests.sh --offline-reports  # synthetic views, progress, recovery and reports
bash tests/run_tests.sh        # unit tests, no nmap needed
python3 -I tests/test_preserve_reports.py  # isolated report copies
python3 -I tests/test_docs.py  # links, options and settings in the docs
bash tests/e2e.sh              # needs nmap + python3; scans 127.0.0.1:8000
shellcheck -x -S error nmapReconFlow.sh lib/*.sh install.sh tests/e2e.sh
```

On macOS run them with Homebrew bash: `"$(brew --prefix)/bin/bash" tests/run_tests.sh`.

CI (`.github/workflows/ci.yml`) runs lint, then unit + e2e tests on Ubuntu,
Debian (container), Kali (container) and macOS, plus a `docker-build` job that
builds the image and smoke-tests it. Some e2e sections only run where they can:
the UDP scan needs root (Debian/Kali containers). The Kali job
also checks that every package in the `Dockerfile` exists. The e2e log prints
per-phase timings (`# timing:` lines) for diagnosing slow platforms.

Add a unit test for every new function, and an e2e check for every new flag.
Unit tests run under `set -u`, so initialise any global a function reads.

## Writing documentation

Describe what the code does today and test each command you add. Use plain
sentences, descriptive headings and link text, and no em or en dashes.
`tests/test_docs.py` checks links, options and settings.

## Dependency updates

Use current stable releases for CI tools. Verify the release commit or
checksum before changing a pin. Use the supported package repositories
for each operating system. If backward compatibility requires an older
version, document the affected OS, the reason and when the exception can
be removed.

## Coding standards

- camelCase for variables and functions (`newVariable`, `portScan`).
- `${var}` braces and quoting everywhere (`"${myVar}"`) unless word splitting is intended.
- Output files use underscores and include `${HOST}`: `Port_${HOST}.nmap`.
- Comment the purpose of every function and of any non-obvious line.
- Colors via the `${RED}`/`${GREEN}`/... variables (they are empty when output is not a terminal).
- Every external tool runs through `run_with_timeout()`.
- Functions that can fail return their exit code; scan phases propagate nmap's.

## Cross-platform rules (each one was a real bug)

| Don't | Do | Why |
|-------|----|-----|
| `sed -i` | `sed_inplace` | BSD sed needs `-i ''` |
| `setsid cmd &` | `_spawn_group cmd` | macOS has no setsid |
| `readlink -f`, `realpath` | `_resolve_path` | missing on older macOS |
| `echo -e`, `\e[` | `printf`, `\033[` | BSD/bash 3.2 differences |
| `printf "${GREEN}---"` | `printf -- "${GREEN}---"` | with colors off the format starts with `-` |
| `grep "389/tcp"` | `grep "^389/tcp"` | matches 3389 otherwise |
| `grep -v "#"` | `grep -v "^#"` | versions contain `#` (`RPC #100000`) |
| `--max-scan-delay 20` | `--max-scan-delay "$(nmap_delay_arg)"` | nmap reads a bare number as seconds |
| `grep -c x \|\| echo 0` | `n="$(grep -c x)"; echo "${n:-0}"` | prints `0` twice |
| `wc -l < f` in output | `$(($(wc -l < f)))` | macOS pads with spaces |
| hardcoded `/usr/share/...` | `find_wordlist`, `find_nmap_datadir` | Homebrew/Kali paths differ |
| `$USER` for root checks | `id -u` | `$USER` is unset in containers |
| `wait -n -p`, `${var@Q}` | per-PID `wait`, explicit quoting | bash 4.3 compatibility |

## Keeping reports safe

Recommendations are untrusted text. Never execute report lines, including
during generation, preview or unattended use. Test changes with inert fixtures
and stubs in a temporary folder. See `tests/test_safety.sh`.

## Commits and PRs

Keep changes focused and describe what you verified. Record planned work
in [ROADMAP.md](ROADMAP.md). When a feature ships, update its status and
document behavior changes and migration steps in [CHANGELOG.md](CHANGELOG.md).
Do not add a "Generated with Claude Code" line to PR descriptions or commits.

## Project review

See the [quality audit and prioritized backlog](docs/AUDIT.md) and
[privacy and reporting guidance](SECURITY.md) before submitting examples.
