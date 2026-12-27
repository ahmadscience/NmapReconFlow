# Platform guide: Kali, Debian, Ubuntu, macOS and Docker

| Platform | Status | Install |
|----------|--------|---------|
| Kali Linux (rolling) | CI-tested | `sudo ./install.sh --with-deps --with-recon` |
| Debian 12+ | CI-tested | `sudo ./install.sh --with-deps --with-recon` |
| Ubuntu 22.04+ | CI-tested | `sudo ./install.sh --with-deps --with-recon` |
| macOS 13+ (Intel & Apple Silicon) | CI-tested | `brew install bash nmap`, then `./install.sh` |
| Fedora/RHEL, Arch | best effort | `install.sh` knows dnf/pacman; not in CI |
| Docker (Kali image) | Build tested in CI | see below; use `-it` for live controls |
| Windows (native) | not supported | Use WSL2 and the Linux instructions, or Docker |

CI (`.github/workflows/ci.yml`) runs the unit tests and `tests/e2e.sh` (real
nmap scans of a local web server, a campaign, explore/export/diff, signal
handling) on Ubuntu, Debian, Kali and macOS for every push. Debian and Kali run
as root, so they also cover UDP scans. A
`docker-build` job builds the Docker image and checks that it starts and
contains nmap, nikto and ffuf.

## Requirements

- **bash 4.3+.** The script fixes common cases itself:
  - `sh nmapReconFlow.sh` (dash on Debian/Ubuntu) and `zsh nmapReconFlow.sh` re-launch under bash.
  - macOS `/bin/bash` is 3.2. The script re-launches with Homebrew bash
    (`/opt/homebrew/bin/bash` or `/usr/local/bin/bash`) when installed.
- **nmap.**
- **perl.** Used to put each tool in its own process group so timeouts and
  Ctrl+C kill the whole tree. It ships with macOS and is always present on
  Debian/Ubuntu/Kali (`perl-base` is essential). Without perl, `setsid` is used.
- HTML reports need no additional packages. DNS utilities are optional.
  Generated recommendations are saved as text. You can read them without
  installing the suggested tools.
- **A terminal for live controls.** Scans run without one. Pause and speed
  keys need `/dev/tty`, so Docker needs `-it` and SSH needs a terminal session.

## `install.sh`

```
sudo ./install.sh [--with-deps] [--with-recon] [--prefix DIR] [--no-link]
```

- Use `--no-link` with an absolute `--prefix` to keep the project files in
  one folder without changing the system command. The installer preserves
  existing unrelated files and symlinks.
- Copies the tool to `/usr/local/share/nmapReconFlow` (or `--prefix`) and links
  `/usr/local/bin/nmapReconFlow`.
- `--with-deps`: bash, nmap, curl, DNS tools, ping, perl.
- `--with-recon`: ffuf, gobuster, nikto, whatweb, sslscan, smbclient, smbmap,
  ldap-utils, snmp, dnsrecon, nfs-common, ssh-audit, enum4linux-ng,
  exploitdb, wordlists/seclists (Debian family). Each
  package is tried separately. Packages your distro lacks (Ubuntu/Debian don't
  ship several Kali tools) are listed at the end instead of aborting.
- macOS: Homebrew refuses to run as root, so under `sudo` the installer runs
  `brew` as your user.
- Derivatives (Parrot, Mint, Pop!_OS, Rocky, Alma, Manjaro) are recognised via `ID_LIKE`.

## UDP scans and root

UDP scanning needs raw sockets:

| Situation | Behaviour |
|-----------|-----------|
| running as root (incl. Docker) | scans directly, no sudo |
| sudo works without a password, or the ticket is cached | `sudo -n nmap ...` |
| interactive terminal, sudo needs a password | asks once, then scans |
| autopilot / no terminal / piped targets, and sudo needs a password | **skips UDP** (phase shows `skipped`, note "needs root") instead of hanging |
| no sudo installed | skips UDP |

To include UDP in an unattended run, run `sudo -v` first or run as root.

## macOS notes

- `brew install bash nmap`. Homebrew nmap's data dir (`share/nmap`) is found
  from the binary's location, on both Intel and Apple Silicon.
- `ping` there is IPv4-only, so IPv6 targets use `ping6` with an external timeout.
- No `setsid`, `timeout`, `realpath` or GNU sed is needed.

## Docker

```bash
docker build -t nmapreconflow .
docker run --rm -it --net=host -v "$PWD:/output" nmapreconflow -H 10.10.10.10 -t All -a
docker run --rm -it -v "$PWD:/output" nmapreconflow --explore /output/10.10.10.10
```

The image is Kali with nmap and the recon tools preinstalled. It runs as root
(UDP works). `--net=host` gives scans the host's network view. Docker's
default capabilities include `NET_RAW`, which nmap's SYN/UDP scans need.

## Output and terminals

- Colors and the live progress bar appear only on a terminal. Piped output,
  cron and CI get plain text (`NO_COLOR=1` / `--no-color` force this,
  `FORCE_COLOR=1` overrides).
- Pipe targets in: `echo 10.0.0.1 | nmapReconFlow.sh -f - -t Port`. This
  implies autopilot, since stdin is not a keyboard.
- **Live controls** (`p` pause, `c` continue, `1`/`2`/`3` speed, `?` help,
  `q` stop) appear only when all of these are true: `/dev/tty` is readable, the
  run is not in autopilot, and it is a single target or a sequential campaign.
  They are off for parallel campaigns (`-P 2` or more) and when input is piped;
  the run prints one line to say so. `LIVE_CONTROLS=false` turns them off.
- Docker: `docker run --rm -it ...` keeps the terminal. Without `-it`, controls
  are off (the scan still runs). SSH: use an interactive session; a command
  run with `ssh host '...'` has no terminal.
- A speed change applies to the **next** nmap step. The current scan keeps its
  timing and rate. Ctrl+C and `q` are stops, not pauses; use `p` to pause.
- `--recover DIR` and `--resume` do not need special permissions. `--recover`
  writes nothing; `--resume` asks before new traffic when a terminal is present.

## Troubleshooting

| Symptom | Cause / fix |
|---------|-------------|
| `requires bash 4.3+` on macOS | `brew install bash` |
| UDP phase `skipped (needs root)` | run as root or `sudo -v` before an autopilot run |
| `Cannot read exclusion file` | `-x` needs an existing, readable file |
| `Unsupported exclusion entry` | Use IPv4 or IPv6 addresses, CIDR ranges or host names. Other formats stop the run, because an ignored entry would be scanned |
| Missing `summary.html` | Check that HTML output was selected and reporting is enabled. Check the output folder and available disk space. |
| `ndiff` Python `TypeError` | upstream ndiff bug; use `--diff` |
| One port takes ~2 minutes in the Script scan | nmap couldn't identify that service, so version detection tries all ~30 probes (5 s timeout each). Normal on every OS; recognised services take seconds. (In CI this shows up on macOS because nmap there doesn't recognise the Python test server; real servers such as Apache are identified in ~7 s on macOS, same as Linux.) |
| Want to resume after Ctrl+C | re-run the same command with `--resume`. It shows a preview and asks on a terminal. Partial scans are redone, finished ones skipped |
| `--recover` exits 1 | Something is unfinished, failed, skipped or uncertain. Read the steps and partial files; keep the originals |
| Live controls do not appear | Autopilot, piped input and parallel campaigns turn them off. Run in a real terminal without `-a`, or check `LIVE_CONTROLS` |
| A speed key seems to do nothing | It applies to the next nmap step; the current scan keeps its rate |
