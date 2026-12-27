# Changelog

## 3.0.0-dev

This development version adds flexible target input, separate discovery and
service identification, incremental progress, read-only recovery, resume
confirmation, live pause/continue and runtime speed controls. The
[roadmap](ROADMAP.md#limits-and-known-limits) lists the remaining limits. No
release has been published yet.

### Changed: exit codes

- A scan now exits 1 when a step fails or times out, or a report cannot be saved.
  It used to exit 0. The run still continues to its end and keeps all results.
  Campaigns mark such targets as `error` and exit 1. Skipped steps do not count
  as failures. **Action needed:** review scripts that use `set -e`, `&&` or
  scheduled jobs that react to exit codes.

### Fixed: scope, reports and settings

- **Exclusions (`-x`, `EXCLUDE_FILE`) could be bypassed.** Fixed cases: a host
  name that resolves to an excluded address, a second entry on one line, IPv6
  ranges and alternative IPv6 spellings, and the `/24` sweep of `-t Network`.
  Nmap now also receives the list through `--excludefile` on every scan.
  **Action needed:** entries that cannot be enforced, such as `10.0.0.1-5`, were
  silently ignored and now stop the run with exit code 1.
- A `|` in a service banner no longer breaks the YAML header or shifts columns in
  CSV and JSON. It is written as `/`.
- `Vulns` without open ports finishes with a note. It used to send an invalid
  port list to Nmap and report a failure.
- A failed DNS lookup is no longer shown as an address, and aliases resolve to
  their address.
- Ctrl+C reaches rustscan, naabu and masscan. Live control messages no longer
  mix with the ports they find.
- Repeating a scan in the same folder now says that saved results were reused.
- `TIMEOUT_CAMPAIGN`, `DEFAULT_SCAN_TYPE`, `FFUF_RATE` and `WPSCAN_THROTTLE` were
  documented but never had an effect. They are removed from the example file and
  still accepted in existing files.
- Reports no longer claim that every unlisted port was unchecked.
- New `tests/test_docs.py` checks links, option lists, settings and punctuation.

### Upgrading from 2.x

This development version includes breaking changes. No release has been published.

- The legacy `nmapAutomator.sh` launcher exits with status 2. Review saved
  shortcuts and scheduled jobs. They will no longer start automatically.
- Generated follow-ups are saved in `nmap/Recon_<host>.nmap` for review.
  No follow-up commands run, even in unattended mode. Earlier scan phases
  still use the network. Treat suggestions as untrusted text.
- Remove `--brute`, `--nuclei` and `--screenshots` from saved arguments.
  Remove `RUN_BRUTE`, `RUN_NUCLEI` and `RUN_SCREENSHOTS` from settings.
  Enabling a retired option stops startup.
- `--dry-run` shows settings offline. It does not expand targets, verify
  authorization, generate commands or create reports.
- [Platform notes](docs/PLATFORMS.md) cover macOS, Debian, Kali and Ubuntu.

### Safety and compatibility
- Campaign reports distinguish **Unknown** from zero. In the YAML header,
  unavailable counts are now `null`. Consumers should allow missing values.
  Individual report headers now include port states. Only explicit
  `open` rows count toward the campaign total. Service identification uses the
  same rule: `open|filtered` is not probed.
- Report additions are additive. Existing numbering moved from 6 to 8 phases
  for `All` because `Service` and `UDP_Service` were added. Consumers of
  `Steps finished in this run` should expect the new counts.
- `summary.md` and `summary.json` are replaced atomically; a failed write keeps
  the previous file. Incomplete raw nmap files are preserved with a
  `.partial.<timestamp>` suffix.
- Live controls need a terminal and are off in autopilot, pipes and parallel
  campaigns. Ctrl+C and `q` stop; they are not a pause. Recovery reads saved
  records only and cannot restore unwritten data.
- Use `--wizard` alone. Mixed options now stop before prompting so the wizard cannot discard safety flags.
- Local configs now require explicit selection with `-c ./nmapReconFlow.conf`.
  Settings use literal values. Invalid settings and missing explicit files stop
  startup. A config cannot disable an active dry run or replace a supplied exclusion file.
- Unknown options, repeated settings and conflicting exclusion files now
  stop startup with an explanation. Use one exclusion list and remove
  duplicate settings before trying again.
- New files use a restrictive permission mask. Git and Docker exclude common private output.
- Fixed the installer executable bit and the exit status of `--help`.


### Added
- **Pasted target lists.** `-H` accepts commas, spaces and newlines. One entry
  keeps the single-target path; more entries show a campaign preview before any
  scan. The preview lists accepted entries by kind, rejected entries with a
  specific reason, duplicates, exclusions and range sizes. `-f` uses the same
  parser. Declining the `[Y/n]` question creates no campaign folder. `--dry-run`
  shows the parse summary only: no DNS, no range expansion and no files.
- **Discovery before service identification.** `Full` and `UDP` are discovery
  phases. New `Service` and `UDP_Service` phases probe only ports recorded as
  exactly `open`; `open|filtered` is reported as uncertain and is not probed.
  File names `Full_Extra_*` and `UDP_Extra_*` remain. The dashboard groups
  phases into Discovery, Service identification and Review.
- **Evidence fields in reports.** Markdown, HTML, JSON and YAML now add
  `observation` (`confirmed`/`uncertain`) and `service_evidence`
  (`probe`/`port_table`/`none`), plus a Discovery and service identification
  section. CSV and JSONL exports are unchanged. An unlisted port is described as
  unchecked, not closed; a port-number service name is described as a guess.
- **Incremental progress.** `.nmapReconFlow.state` gains `Phase=running` and
  `# <epoch> <ISO-UTC>` comments. A new append-only
  `.nmapReconFlow.events` records run start/stop, phase start/end/skip, pause,
  resume and speed changes. `progress.md` is rewritten atomically with the
  target, type, profile, state, last saved time, stage/phase table, unfinished
  steps, a control-change history and a capped file inventory with
  complete/partial states. Control changes are also kept as state-file comments.
  It is written even with `--no-report`. `summary.md` and `summary.json` writes are now
  atomic. Incomplete nmap output is moved to `<name>.partial.<timestamp>`
  before a rescan instead of being deleted.
- **Read-only recovery.** `--recover <DIR>` inspects a target or campaign
  folder without scanning or writing. It shows the last saved time, each
  phase's outcome, saved files with complete/partial states, whether resuming
  is possible and the exact command. Exit codes: 0 complete, 1 unfinished or
  uncertain, 2 cannot read. Older records without times say so.
- **Resume preview.** `--resume` shows the recovery summary and asks `[y/N]`
  on a terminal before any new network call, output folder or run log. `-a` or
  piped input prints the preview and continues. Declining exits 2 and changes
  nothing. Finished phases are reused. Campaign resume remains per target.
- **Live controls.** On a terminal (not autopilot, not piped, not a parallel
  campaign), `p` pauses the scan group and its time limit, `c` continues,
  `1`/`2`/`3` change speed, `?` shows help and `q` stops with status 130.
  Paused time is excluded from timeouts. If the terminal closes while paused,
  the reader auto-resumes. `LIVE_CONTROLS=true|false` controls the feature.
- **Runtime speed.** A speed key sets `SCAN_PROFILE` and the four nmap knobs
  explicitly, records old and new values with a timestamp, and shows the change
  in the header, dashboard, events, `progress.md` and additive
  `speed_changes:` YAML. The change applies to the next nmap step; a running
  nmap keeps its rate. The timing, retry, rate and scan-delay knobs are passed
  to every nmap step, so a speed change fully applies to the next step.
- [HTML reports](docs/READING_REPORTS.md#read-the-html-report) explain step
  outcomes, uncertain port states and CVE references. The standalone page
  replaces the earlier XML transformation and works with partial results.
  Original XML files remain separate. A failed render preserves the previous page.
- [Offline recovery](docs/RESULTS.md#recover-intact-files-from-a-backup)
  saves files matching the backup index in a fresh private folder.
  `RECOVERY.txt` lists saved files, warnings and available phase history.
- Markdown summaries lead with step outcomes, distinguish prior results
  from fresh work and explain missing records and CVE references.
- Compound port states such as `open|filtered` appear as `open or filtered`
  in parsed reports and exports so the service stays in its own column.
- [Check a saved copy](docs/RESULTS.md#check-a-saved-copy) with `--verify`.
  The check reads the private folder offline and identifies missing,
  changed and unindexed files without needing the originals.
- The offline index explains the latest readable status of each recorded
  phase. It flags incomplete entries and distinguishes skipped work from
  errors and timeouts.
- [Offline text preservation](docs/RESULTS.md#save-a-copy-after-an-interruption) copies existing reports into a private folder with a plain-text index.
- `sh nmapReconFlow.sh --sample` displays a short offline lesson before loading any settings.
- `install.sh --no-link` leaves system commands untouched. Existing unrelated links and files are preserved.
- **Guided setup for beginners**: run `nmapReconFlow` with no options on a terminal (or `--wizard`) and answer seven plain questions (target, scan type, speed, unattended, HTML report, folder, permission). It refuses to scan unless you confirm permission, re-asks invalid input, and prints the equivalent command before running it.
- **[docs/GETTING_STARTED.md](docs/GETTING_STARTED.md)**: a step-by-step guide for new users (install per OS, first safe scan, reading results, choosing a scan type, copy-paste recipes, troubleshooting, glossary). Linked from the top of the README and from `--help`.

### Dependencies
- Guided setup offers HTML on every platform. The browser report no
  longer requires XML, `xsltproc` or a separate stylesheet.
- CI uses checkout v7.0.1 and verifies ShellCheck v0.12.0 before installation.
  Docker builds in CI pull the current rolling base image.
- Removed unused Docker packages and stopped requesting Hydra, nuclei and
  gowitness for retired features. Existing installations are left untouched.

### Tests / CI
- New unit suites cover target parsing and every rejection reason, progress
  snapshots and partial-file preservation, pause/resume process state and speed
  keys, and recovery of complete, interrupted, failed, old, torn and campaign
  records. The suite now has 441 tests.
- E2E adds a pasted-list campaign with an invalid and a duplicate entry, its
  preview text, offline list preview, TERM leaving `running` plus `progress.md`,
  read-only `--recover` exit codes, and `.partial` evidence on resume.
- A pseudo-terminal test drives the real script for the campaign prompt (accept,
  decline, empty list), the `--resume` prompt (N and y), and the live controls
  `p`/`c`/`1`/`2`/`3`/`?`/`q`. It checks exit codes, no folder on decline, a
  stopped and continued nmap process group, the next step's new speed, and the
  pause/resume/speed/stop records in events, state and `progress.md`.
- Offline tests cover report copies, missing summaries, interrupted
  copies, duplicate filenames, unsafe links and invalid destinations.
- The build checks shell syntax and fails on unsuppressed ShellCheck warnings.
- Follow-up execution tests now check that suggestions remain inert.
- The interactive `--explore` menu is unit-tested by driving `_explore_menu` with piped choices (numbered and word aliases, unknown choice, EOF).
- New `docker-build` CI job: builds the `Dockerfile` and smoke-tests the entrypoint (`--version`, `--help`) and that nmap/nikto/ffuf are present in the image.
- GitHub Actions supports manual reruns.

## 2.1.0

### Fixed
- **Campaign (`-f`) and CIDR modes never scanned anything.** `main()` was defined after the campaign dispatch.
- **All recon tools failed on macOS.** `setsid` doesn't exist there; process groups now use perl `setpgrp`.
- `--max-scan-delay` was sent without a unit. nmap reads a bare number as seconds, so the default meant 20 s and the stealth profile made nmap quit. The value is now sent in ms.
- Port matching was unanchored: `389/tcp` matched 3389 (bogus LDAP recon on RDP hosts), and likewise 21/1521, 22/222, 25/125, 53/1053.
- Service lines containing `#` (e.g. `rpcbind 2-4 (RPC #100000)`) were dropped from recon.
- Every vulners CVE was also recorded as a mangled ID built from its URL.
- Duplicate ports were passed to the Vulns scan.
- Ctrl+C/TERM did not reach running tools. Campaign workers had no traps, and watchdog `sleep`s were orphaned, keeping the run log open for up to 10 minutes.
- UDP: no longer relies on `$USER` (unset in containers), works as root without sudo, and skips instead of hanging on a password prompt in autopilot.
- Installed symlink (`/usr/local/bin/nmapReconFlow`) couldn't find `lib/`.
- `--resume` hung on partial scan files and never detected finished recon output.
- Campaign summary counts showed `0\n0`. nmap failures were reported as phase "done".
- An NSE output line like `|_http-open-proxy` was treated as a web port.

### Added
- `exports/` for every target and campaign: `services.csv`, `services.jsonl`, `urls.txt`, `host_port.txt`, `hosts.txt`, `tcp_ports.txt`, `udp_ports.txt`, `cves.csv`, `by_service/`, `nmap_merged.xml`, `nmap_merged.gnmap`. See [docs/EXPORTS.md](docs/EXPORTS.md).
- `--explore <dir> [view]`, `--export <dir>`, `--diff <old> <new>`. See [docs/RESULTS.md](docs/RESULTS.md).
- `-x/--exclude <file>` scope exclusions (IPs, IPv4 CIDRs, hostnames).
- `-f -` reads targets from stdin. Target files may contain CIDR ranges.
- Grepable nmap output (`-oG`, `NMAP_GNMAP`).
- Recon: whatweb, safe per-service NSE (NFS, MySQL, MSSQL, RDP, Redis, MongoDB, VNC, SMTP, IMAP, POP3, memcached, rsync, telnet, FTP), showmount, ssh-audit, enum4linux-ng and NetExec when present, Kerberos/WinRM manual follow-ups.
- Opt-in `--nuclei` and `--screenshots` (gowitness v2/v3).
- `--no-color`, `NO_COLOR`, `FORCE_COLOR`. Colors are off automatically when output is not a terminal.
- `install.sh --with-recon`. The installer detects derivatives via `ID_LIKE`.
- Missing-tool install hints for apt, brew, dnf and pacman.
- `tests/e2e.sh` and a CI matrix running real scans on Ubuntu, Debian, Kali and macOS.

### Changed
- The script re-launches itself with bash when started via `sh`/`zsh`, and with Homebrew bash on macOS.
- Hostname validation accepts single labels (`dc01`) and long TLDs (`.internal`). IPv4 octets must be 0 to 255.
- IPv6 targets get bracketed URLs and `-6` on recon nmap commands.
- `-o` now sets where campaign directories are created.
- `--parallel` must be a positive integer, and flags that take a value reject a missing one.

## 2.0.x
- Scan profiles (`--profile stealth|normal|aggressive`) and per-port recon directories (`--per-port-dirs`).
- HTML report, completion webhooks, opt-in brute force (`--brute`).
- Fast discovery (rustscan/naabu/masscan), CIDR & IPv6 targets, JSON report, nmap XML, searchsploit, manual-commands file, dry-run & resume, Docker image, installer.
- Modular rewrite of nmapAutomator: timeouts, autopilot, campaigns, dashboard, summary report.
