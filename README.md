# NmapReconFlow

NmapReconFlow is an open-source Bash project that automates Nmap workflows
and organizes results into Markdown, JSON and HTML reports. It is based on
[nmapAutomator](https://github.com/21y4d/nmapAutomator) by @21y4d.

**New to Nmap?** [Read a sample report in two minutes](docs/READING_REPORTS.md).
You can follow along in your browser without installing anything or sending
network traffic. Only test systems you own or have explicit permission to assess.

Already have a checkout? Try `sh nmapReconFlow.sh --sample` for a short
offline lesson. It works with the shell included in macOS, without Nmap.

**Interrupted run?** [Preserve saved text files](docs/RESULTS.md#save-a-copy-after-an-interruption) before reusing the folder.
[Check your copy](docs/RESULTS.md#check-a-saved-copy) or
[recover intact files](docs/RESULTS.md#recover-intact-files-from-a-backup)
from a damaged backup.

[Getting started](docs/GETTING_STARTED.md) · [Reading saved results](docs/RESULTS.md) ·
[Protecting private data](SECURITY.md) · [Planned features](ROADMAP.md) · [Contributing](CONTRIBUTING.md)

**What works today?** Paste targets separated by commas, spaces or newlines.
Discovery and service identification are separate steps, and the report marks
ports as confirmed or uncertain. `progress.md` is saved during a run,
`--recover DIR` explains an interrupted folder, and `--resume` asks before
more traffic. Live pause and speed controls work on a terminal. The remaining
limits are listed in [ROADMAP.md](ROADMAP.md#limits-and-known-limits).

> **Upgrading from 2.x?** [Read the migration notes](CHANGELOG.md).
> Generated follow-ups are saved for review only. The earlier scan phases
> still contact the selected systems. Use the sample report for offline learning.

[Report a bug](https://github.com/ahmadscience/NmapReconFlow/issues/new/choose) ·
[Report a security issue privately](https://github.com/ahmadscience/NmapReconFlow/security/advisories/new)

<details>
<summary>Changes since nmapAutomator</summary>

NmapReconFlow is a major overhaul of nmapAutomator with these improvements:

- **Autopilot mode** (`-a`) — run the entire pipeline unattended, zero prompts.
- **Multi-target campaigns** (`-f targets.txt`) — give it a file of IPs and forget. Sequential by default, parallel with `-P N`.
- **Progress dashboard** — real-time status of each scan phase with elapsed time.
- **Summary report** — generates `summary.md` with YAML front matter (AI/tool readable) and markdown body (human readable). Includes port discovery timeline and finding confidence levels.
- **Signal handling** — Ctrl+C cleans up all background processes. No more orphaned nmap jobs.
- **Cross-platform** — tested in CI on macOS, Kali, Debian and Ubuntu with real nmap scans.
- **Configurable** — rate limits, timeouts, wordlist paths, tool preferences via config file.
- **Fast port discovery** — optionally feed the Full scan with rustscan/naabu/masscan so nmap only scans open ports (minutes → seconds).
- **CIDR & IPv6 targets** — `-H 10.0.0.0/24` auto-expands into a campaign; IPv6 targets scanned with `nmap -6`.
- **JSON output** — `--format json` (or `both`) writes `summary.json` for tooling.
- **Nmap XML** — `-oX` written alongside `-oN`, available separately for technical review.
- **searchsploit** — offline Exploit-DB lookup against the scan's XML.
- **Dry-run & resume** — `--dry-run` shows settings offline; `--resume` skips already-completed phases.
- **HTML report** — `--html` saves a [standalone browser report](docs/READING_REPORTS.md#read-the-html-report) explaining what finished and what the results mean.
- **Notifications** — set `NOTIFY_WEBHOOK` to ping Slack/Discord/a generic webhook when a scan or campaign finishes.
- **Scan profiles** — `--profile stealth|normal|aggressive` presets nmap timing, rate, retries, and scan-delay in one flag.
- **Per-port output dirs** — `--per-port-dirs` groups recon output under `recon/<port>/` (AutoRecon-style) instead of a flat folder.
- **Guided setup** — run with no options (or `--wizard`) to answer a few plain questions instead of learning flags; it shows the equivalent command so you learn as you go.
- **Docker & installer** — `Dockerfile` (Kali + tools) and `install.sh` (`--with-deps`, `--with-recon`).
- **Exports for other tools** — every run writes `exports/`: `services.csv`/`.jsonl`, `urls.txt`, `host_port.txt`, port lists, per-service target lists, and one merged nmap XML/gnmap (Metasploit `db_import`, nuclei, httpx, brutespray, spreadsheets).
- **Explore results** — `--explore <dir>` browses a target or campaign (interactive menu, or views like `ports http`, `urls`, `vulns`, `search <regex>`).
- **Diff runs** — `--diff <old> <new>` shows new/closed ports, changed versions and CVE changes (exit 1 when something changed: cron-friendly).
- **Scope control** — `-x/--exclude <file>` never scans listed IPs/CIDRs/hosts (single, campaign and CIDR modes).
- **Pipe targets in** — `echo 10.0.0.1 | nmapReconFlow.sh -f - -t Port`.
- **Paste a list** — `-H "a, b c"` accepts commas, spaces and newlines, removes duplicates and explains rejected entries before scanning.
- **Incremental progress** — `progress.md` and a timestamped event record are saved during the run, so an interruption leaves usable facts behind.
- **Recovery and resume** — `--recover DIR` is a read-only report; `--resume` shows what will run and asks before making more traffic.
- **Live controls** — on a terminal, pause (`p`), continue (`c`) and change speed (`1`/`2`/`3`) without restarting. Keys and limits are shown by `?`.
- **Discovery before service identification** — `Full` and `UDP` finish discovery first; only ports recorded as exactly `open` are probed.

</details>

## Features

### Scan Types
| Type | Description | Time |
|------|-------------|------|
| Network | Discover live hosts on the network | ~15 seconds |
| Port | Check a selection of TCP ports | ~15 seconds |
| Script | Version detection + NSE scripts on found ports | ~5 minutes |
| Full | All 65535 ports, then service identification on the confirmed-open extras | ~5-10 minutes |
| UDP | UDP discovery, then service identification on the confirmed-open extras (requires sudo) | ~5 minutes |
| Vulns | CVE detection + vulnerability scripts | ~5-15 minutes |
| Recon | Save follow-up suggestions for review | varies |
| All | Run everything | ~20-30 minutes |

### Autopilot Mode
```bash
./nmapReconFlow.sh -H 10.10.10.10 -t All -a
```
Skips interactive prompts. Generated suggestions remain review only.

### Live Controls

On a terminal, a single-target or sequential-campaign run shows these keys in
the header. `?` repeats them with the cost of each speed.

| Key | Action |
|-----|--------|
| `p` | Pause the scan group and its time limit. Saved files are unchanged. |
| `c` | Continue after a pause. |
| `1` | Stealth: about 100 packets/s, least load, slowest. |
| `2` | Normal: about 500 packets/s. |
| `3` | Aggressive: about 5000 packets/s, most load. Can disturb fragile systems or trigger alarms. |
| `q` | Stop. The current step stays unfinished; saved files are kept. |

A speed change applies to the **next** nmap step. A running scan keeps its rate.
`Ctrl+C` is a stop, not a pause. Controls are off in autopilot (`-a`), when
input is piped, and for parallel campaigns (`-P 2` or more); the run says so
once. Set `LIVE_CONTROLS=false` to turn them off. They need a real terminal
(`/dev/tty`), so use `docker run -it` or an SSH session with a terminal.

### Multi-Target Campaigns
```bash
# Paste a list: commas, spaces and newlines all work. Duplicates are removed.
./nmapReconFlow.sh -H "10.10.10.10, 10.10.10.11 10.10.10.12" -t Port -a

# targets.txt: one or more entries per line, # for comments
./nmapReconFlow.sh -f targets.txt -t All -a

# Parallel (2 targets at a time); live controls are off
./nmapReconFlow.sh -f targets.txt -t All -a -P 2
```
A list is checked offline before any scan. The preview shows entries read,
accepted targets by kind, the first 20 accepted entries, each rejected entry
with a reason, duplicates, exclusions and expanded range sizes (ranges use
`nmap -sL`, never in `--dry-run`). On a terminal without `-a`, it asks
`Continue with N targets? [Y/n]`. Declining exits **2**. An empty list or a
list with no valid target exits **1**. Neither creates a campaign folder. Each
target gets its own output directory, and a campaign summary is generated at
the end.

### Progress and Recovery

- `progress.md` is rewritten atomically at every phase start, finish and skip,
  on pause/resume/speed changes, on stop and at completion. It is written even
  with `--no-report`.
- `.nmapReconFlow.state` records `Phase=running` and `Phase=done`, with
  timestamp comments. `.nmapReconFlow.events` is an append-only TSV history.
- `--recover DIR` reads a target or campaign folder without writing or scanning.
  It shows the last saved time, each recorded outcome, complete or partial nmap
  files, whether resuming is possible and the exact command. Exit codes: **0**
  every recorded step finished and every nmap file is complete, **1** unfinished,
  failed or uncertain work, **2** the folder cannot be read.
- `--resume` shows a short preview and asks `[y/N]` on a terminal before any new
  network call. With `-a` or piped input it prints the preview and continues.
  Declining exits 2 and changes nothing. An incomplete nmap file is kept as
  `<name>.partial.<timestamp>` before a rescan.
- Campaign resuming is per target:
  `-H <host> -t <type> -o <campaign>/<target-dir> --resume`.
- A stop (Ctrl+C or `q`) is not a pause. Recovery reads saved records only; it
  cannot restore data that was never written.

### Summary Report
Open `summary.md` and start with [What finished?](docs/READING_REPORTS.md#did-the-work-finish)
to see which steps finished, failed, timed out or used previous results.
The report also includes the following details.
- **YAML front matter**: structured data for AI tools and scripts (ports, services, vulns, timing)
- **Recorded port states** with service versions and discovery source
- **Port discovery timeline**: which scan found which ports
- **CVE references** with their source and limits
- **Step outcomes** with durations when available

### Configuration
Settings are optional. For personal defaults, use
`~/.config/nmapReconFlow/config` or `~/.nmapReconFlow.conf` in that order.
To use a reviewed project file, explicitly pass `-c ./nmapReconFlow.conf`.
Local files are no longer loaded automatically. A local config blocks a new
run until you select a file or move it aside. Offline views ignore it.

Use literal `NAME=value` lines from the [example](nmapReconFlow.conf.example).
Quote paths containing spaces. Shell expressions and variable expansion are
unsupported. Check the reported line number if a setting is rejected.
Keep configs private, especially if they contain webhook URLs.

## Requirements

- **bash** 4.3+ (macOS: `brew install bash`; the script re-launches itself with
  Homebrew bash automatically, and also works when started as `sh nmapReconFlow.sh`)
- **nmap**
- **perl** (process-group handling; preinstalled on macOS, Debian, Ubuntu, Kali)
- **Recommended**: [ffuf](https://github.com/ffuf/ffuf) or [gobuster](https://github.com/OJ/gobuster)
- **A terminal for live controls.** Scans work without one; pause and speed keys need `/dev/tty`.

Follow-up tools are unnecessary for reading saved reports or suggestions.
Native Windows is not supported. Use WSL2 and the Linux instructions, or Docker.

### Platform support

| Platform | Status | Notes |
|----------|--------|-------|
| Kali Linux | CI-tested | Everything packaged; `install.sh --with-deps --with-recon` |
| Debian 12+ | CI-tested | Core + most recon tools via apt |
| Ubuntu 22.04+ | CI-tested | Core via apt; some recon tools need manual install |
| macOS 13+ (Intel/Apple Silicon) | CI-tested | `brew install bash nmap`; no `setsid` needed (uses perl) |

UDP scans need root. When not root, NmapReconFlow uses `sudo` if it can; in
autopilot (or with no terminal) it never blocks on a password prompt and skips
UDP instead (run `sudo -v` first to include it). Live controls need a terminal
and are off in autopilot, pipes and parallel campaigns. Details and
troubleshooting: [docs/PLATFORMS.md](docs/PLATFORMS.md).

## Installation

```bash
git clone https://github.com/ahmadscience/NmapReconFlow.git
cd NmapReconFlow
```

### macOS
```bash
brew install bash nmap
```

### Kali / Debian / Ubuntu
```bash
sudo ./install.sh --with-deps               # nmap, bash, ping, dig
```

### Docker
```bash
docker build -t nmapreconflow .
docker run --rm -it --net=host -v "$PWD:/output" nmapreconflow -H 10.10.10.10 -t All -a
```

## Usage

```
./nmapReconFlow.sh -h

Usage: nmapReconFlow.sh -H/--host <TARGET-IP> -t/--type <TYPE>
       nmapReconFlow.sh -f/--file <TARGETS-FILE> -t/--type <TYPE>

Required:
  -H, --host <TARGET>       Target, or a pasted list (commas/spaces/newlines)
  -f, --file <FILE>         File with targets (one or more per line)
  -t, --type <TYPE>         Scan type

Optional:
  -a, --autopilot           Run unattended, no prompts
  -d, --dns <DNS>           Custom DNS server
  -o, --output <DIR>        Output directory
  -s, --static-nmap <PATH>  Path to static nmap binary
  -r, --remote              Remote mode (limited scans)
  -c, --config <FILE>       Config file path
  -P, --parallel <N>        Campaign parallelism (default: 1)
  -x, --exclude <FILE>      Never scan IPs/CIDRs/hosts listed in FILE
  --resume                  Reuse finished phases; show a preview first
  --recover <DIR>           Read-only report of saved progress (no scan)
  --no-report               Skip summary.md generation
  --no-exports              Skip exports/
  --format <FORMAT>         Report format: markdown, json, or both
  --dry-run                 Preview settings offline without running tools
  --html                    Save an offline report with step outcomes
  --profile <NAME>          Timing profile: stealth, normal, aggressive (default: normal)
  --per-port-dirs           Group recon output under recon/<port>/ (AutoRecon-style)
  --no-color                Plain output (also NO_COLOR=1; automatic when piped)
  --wizard                  Guided setup: answer a few questions (also: run with no options)
  -v, --version             Print version

Results tools (no scanning, no nmap needed):
  --explore <DIR> [VIEW]    Browse results; VIEW: summary, hosts, ports [FILTER],
                            services, urls, vulns, recon, commands,
                            show <FILE>, search <REGEX>
  --export <DIR>            (Re)build exports/ for a result or campaign directory
  --diff <OLD> <NEW>        Compare two runs
```

`-f -` reads targets from stdin. Target files may contain IPs, hostnames,
IPv6 addresses and CIDR ranges, with `#` comments. Entries may be separated by
newlines, commas or spaces.

`-H` accepts one target or a pasted list. One entry keeps the single-target
path; more than one becomes a campaign after the preview and confirmation. A
CIDR range (e.g. `10.0.0.0/24`) is expanded and run as a campaign. IPv6
addresses are scanned with `nmap -6`; `[::1]` is accepted and normalized.
Rejected entries explain the fix, for example an `http://` prefix, a
`host:port`, `user@host`, a wildcard or a file passed to `-H`.

### Examples
```bash
# Single target, all scans, autopilot
./nmapReconFlow.sh -H 10.10.10.10 -t All -a

# Quick port scan
./nmapReconFlow.sh -H 10.10.10.10 -t Port

# Recon with custom DNS
./nmapReconFlow.sh -H academy.htb -t Recon -d 1.1.1.1

# Pasted list (duplicates and bad entries are reported first)
./nmapReconFlow.sh -H "10.10.10.10, 10.10.10.11 10.10.10.12" -t Port -a

# Multi-target campaign
./nmapReconFlow.sh -f targets.txt -t All -a

# Read an interrupted folder without changing it
./nmapReconFlow.sh --recover results/10.10.10.10

# Custom config and output dir
./nmapReconFlow.sh -H 10.10.10.10 -t All -a -c custom.conf -o results/

# Quiet/slow scan with per-port recon folders
./nmapReconFlow.sh -H 10.10.10.10 -t All -a --profile stealth --per-port-dirs

# Fast and loud (labs/CTFs)
./nmapReconFlow.sh -H 10.10.10.10 -t Full -a --profile aggressive

# Targets from a pipe, with a scope exclusion list
cat scope.txt | ./nmapReconFlow.sh -f - -t All -a -x out-of-scope.txt

```

### Exploring Results
```bash
./nmapReconFlow.sh --explore 10.10.10.10              # interactive menu
./nmapReconFlow.sh --explore campaign_20260101_120000 ports 'http|ssl'
./nmapReconFlow.sh --explore 10.10.10.10 search 'Apache/2\.4\.49'
./nmapReconFlow.sh --diff results/monday results/friday  # what changed?
```

### Using the Exports with Other Tools
Every run writes `exports/` (campaigns also get an aggregated
`campaign_*/exports/`). Rebuild any time with `--export <dir>`.

| File | Use it with |
|------|-------------|
| `hosts.txt` | `nmap -iL hosts.txt`, `masscan -iL` |
| `tcp_ports.txt` / `udp_ports.txt` | `nmap -p "$(cat tcp_ports.txt)" -iL hosts.txt` |
| `host_port.txt` | `httpx -l`, `nuclei -l`, `testssl.sh --file` |
| `urls.txt` | `nuclei -l`, `ffuf`, `gowitness scan file -f`, `eyewitness -f` |
| `services.csv` | spreadsheets, `pandas.read_csv`, SIEM import |
| `services.jsonl` | `jq 'select(.service=="ssh")'`, Elastic, Splunk |
| `cves.csv` | tracking / reporting |
| `by_service/<svc>_tcp.txt` | `hydra -M`, `nxc`, per-service tooling |
| `nmap_merged.xml` | Metasploit `db_import`, `xsltproc`, nmap-parse-output, Faraday, Dradis |
| `nmap_merged.gnmap` | `brutespray -f`, grep/awk |

Formats and more recipes: [docs/EXPORTS.md](docs/EXPORTS.md). Explore/diff
details: [docs/RESULTS.md](docs/RESULTS.md).

### Scan Profiles
`--profile` sets nmap timing knobs in one flag. Any explicit `NMAP_*` value in
your config overrides the profile.

| Profile | Timing | Max rate | Retries | Max scan-delay |
|---------|:------:|:--------:|:-------:|:--------------:|
| stealth | `-T2` | 100/s | 2 | 200 |
| normal (default) | `-T4` | 500/s | 1 | 20 |
| aggressive | `-T5` | 5000/s | 1 | 5 |

### Legacy Compatibility
The old launcher exits without starting anything. Review the
[migration notes](CHANGELOG.md) before changing a saved script.

## Output Structure
```
target_ip/
  nmap/
    Port_target.nmap
    Script_target.nmap
    Full_target.nmap
    Full_Extra_target.nmap     # Service identification for extra ports
    UDP_target.nmap
    UDP_Extra_target.nmap      # Service identification for extra UDP ports
    CVEs_target.nmap
    Vulns_target.nmap
    Recon_target.nmap
    Port_target.xml             # Nmap XML (when NMAP_XML=true)
    Port_target.gnmap           # Grepable (when NMAP_GNMAP=true)
  recon/
    _web_urls_target.txt        # When web URLs are present
  exports/                      # CSV, JSONL, URLs, host:port, merged XML (see above)
  progress.md                   # Saved progress snapshot (written during the run)
  .nmapReconFlow.state          # Phase=running/done plus time comments
  .nmapReconFlow.events         # Append-only run history (TSV)
  summary.md                    # Human + AI readable report
  summary.json                  # Machine-readable (when --format json/both)
  nmapReconFlow_target_All.txt  # Full console output
```

## Documentation

| Doc | Contents |
|-----|----------|
| [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) | **Beginners start here**: install, first scan, reading results, recipes, glossary |
| [docs/PLATFORMS.md](docs/PLATFORMS.md) | macOS / Kali / Debian / Ubuntu / Docker setup, UDP & root, troubleshooting |
| [docs/EXPORTS.md](docs/EXPORTS.md) | every `exports/` file, its format, and recipes for nmap, nuclei, httpx, Metasploit, brutespray, jq |
| [docs/RESULTS.md](docs/RESULTS.md) | `--explore` views, `--diff`, `--export`, `--recover`, `--resume`, `progress.md` |
| [nmapReconFlow.conf.example](nmapReconFlow.conf.example) | every config option with defaults |
| [CHANGELOG.md](CHANGELOG.md) | what changed in each version |
| [ROADMAP.md](ROADMAP.md) | implemented features and known limits |
| [errors.md](errors.md) / [learnings.md](learnings.md) | bugs found and fixed, and the lessons behind them |

## Contributing

Pull requests welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the layout,
tests (`tests/run_tests.sh`, `tests/e2e.sh`), and cross-platform rules.

## License

[MIT](LICENSE)
