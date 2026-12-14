# NmapReconFlow roadmap

This page records what shipped in the current development version and the
limits that remain. No release date is assigned. The
[changelog](CHANGELOG.md) describes the changes that affect existing users.

## Implemented in 3.0.0-dev

| Feature | What it does now | Limits |
| --- | --- | --- |
| Paste a list of hosts | `-H` and `-f` accept commas, spaces and newlines. A preview shows accepted entries by kind, rejected entries with a reason, duplicates, exclusions and range sizes. | Ranges expand with `nmap -sL` before a campaign; `--dry-run` never expands or resolves. A terminal is asked before scanning unless `-a` or input is piped. |
| Discovery before service identification | `Full` and `UDP` are discovery phases; new `Service` and `UDP_Service` phases probe only ports recorded as exactly `open`. Reports distinguish confirmed from uncertain ports and show `probe`, `port_table` or `none` evidence. | `open|filtered` is reported as uncertain and is not probed. An unlisted port was not checked; it is not known to be closed. |
| Save progress during an interruption | `.nmapReconFlow.state` records `running` and `done` with timestamps; `.nmapReconFlow.events` is append-only; `progress.md` is rewritten at every step, pause, speed change, stop and completion. | A snapshot cannot contain data that was never written. The file inventory is capped at 200 files. |
| Recover from a crash | `--recover <DIR>` gives a read-only report of last-saved time, outcomes, complete/partial files, resume availability and the exact command. Exit codes: 0 complete, 1 unfinished/uncertain, 2 cannot read. | It cannot continue a job, restore unwritten data or prove the scan covered every port. Campaign resume is per target. |
| Pause and continue | On a terminal, `p` freezes the scan group and its time limit; `c` continues. Paused time is excluded from timeouts. `?` shows the keys. | Controls are off in autopilot, pipes and parallel campaigns. Ctrl+C or `q` is a stop, not a pause. They need `/dev/tty` (Docker `-it`, an SSH terminal, no native Windows). |
| Adjust speed during a run | `1`/`2`/`3` set stealth/normal/aggressive, record old and new values, and show the change in the header, dashboard, events, `progress.md` and `speed_changes:` YAML. Every nmap step now gets `--max-rate`. | A change applies to the next nmap step; a running nmap keeps its rate. The aggressive profile can disturb fragile systems or trigger alarms. |

## Limits and known limits

- **Live controls need a terminal.** They are off in autopilot (`-a`), when
  input is piped, and for parallel campaigns. There is no native Windows
  support; use WSL2 or Docker.
- **A speed change is not instant.** It applies to the next nmap step. The
  current scan keeps its rate and timing.
- **Recovery reads saved records.** `--recover` is read-only and cannot restore
  data that was never written. `--resume` asks before more traffic and reuses
  finished phases, but an interrupted phase starts again. Incomplete nmap
  output is kept as `<name>.partial.<timestamp>`, not deleted.
- **Ctrl+C and `q` stop.** They are not a pause. Use `p` to pause and `c` to
  continue on a terminal.
- **Summaries can merge files from more than one run.** Missing data stays
  unknown. A finished phase does not prove the whole run finished, and an
  unlisted port is not a closed port.
- **Campaign resume is per target.** Use
  `-H <host> -t <type> -o <campaign>/<target-dir> --resume`.
- **Service identification is limited to confirmed-open ports.** An
  `open|filtered` port is reported as uncertain and is not probed.
- **Offline previews do not resolve names or expand ranges.** `--dry-run` checks
  format only. A real campaign expands ranges with `nmap -sL` before the
  confirmation question.
- **Saved records can be incomplete or untrusted.** Treat all output as private
  text and review it before sharing.

## If a run stops today

Keep the original folder. Run `nmapReconFlow.sh --recover <folder>` to see the
last saved time, each phase's latest outcome and any partial files. `progress.md`
also shows the state and unfinished steps. If you plan to continue, run the same
command with `--resume`; it shows a preview and asks before making new traffic.
To keep an offline copy, [save a private copy of existing text files](docs/RESULTS.md#save-a-copy-after-an-interruption)
before reusing the folder. The helper cannot recover data that was never
written. A complete copy can still contain an incomplete report.

## Give feedback

[Report confusing behavior](https://github.com/ahmadscience/NmapReconFlow/issues/new/choose)
with a fictional example and the wording you expected to see. Please keep
real addresses, logs and secrets out of public issues. Use the
[private reporting channel](SECURITY.md#reporting-a-problem) for security problems.
