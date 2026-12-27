# Roadmap QA for 3.0.0-dev

**14 December 2026 · Offline checks passed. Runtime verification remains open.**

The baseline is `087a333` plus the offline test changes described here. The run
used a temporary checkout on macOS arm64 with Bash 5.3.20 and Python 3.15.0.
All 134 Bash assertions and 22 Python tests passed. Bash syntax checks passed
for the main script, libraries and test scripts. ShellCheck found no errors
in the two changed test scripts.

## What the tests establish

| Feature | Verified with synthetic data | Still unverified in this review |
| --- | --- | --- |
| Flexible lists | Mixed commas, spaces, tabs, comments, CRLF and a final line without a newline split correctly. A separate preview fixture shows counts and a rejection reason. | End-to-end input validation, deduplication and exclusion logic. Preview counts were supplied by the fixture. |
| Discovery and identification | The dashboard groups discovery first even with reversed input. Markdown and HTML distinguish confirmed and uncertain observations and explain missing evidence. | Execution order and selection of work by the scanner. |
| Pause and continue | Mock events change the saved snapshot from paused to running. The dashboard displays both states and leaves pending work incomplete. | Keyboard handling, process suspension and elapsed time during a pause. |
| Speed changes | Two dashboard fixtures show distinct labels and rates. Saved events preserve old and new values in YAML and Markdown. | Live input and when the change takes effect. |
| Saved progress | Snapshot, event, state and partial file checks passed. | Recovery of data that was never saved is outside the feature's scope. |
| Crash recovery | All three regression cases below passed, including ten assertions introduced in `087a333`. | No live process was interrupted. |

The 134 assertions include nine new checks in `tests/test_offline_views.sh`.
The other 125 come from the progress, recovery, report and campaign report
suites. The Python tests cover offline report preservation. No live scans,
mock scanner executions or interactive terminal sessions ran in this review.
These results cover one platform and do not establish release readiness.

## Start here or resume after an interruption

From the repository root, check the branch and local changes before editing.
Use Bash 4.3 or newer and Python 3. On macOS, check the Bash version because
the system shell may be older. The offline checks need no scanner or elevated
privileges.

```bash
git status --short --branch
git log -1 --oneline
bash --version
python3 --version
bash tests/run_tests.sh --offline-reports
python3 -I tests/test_preserve_reports.py
```

Each test command should exit 0. At this revision the Bash summary reads
`Tests: 134   Pass: 134   Fail: 0` and Python reports `Ran 22 tests` and `OK`.
If interrupted, rerun both commands from the root. The tests create their
own temporary fixtures. Leave existing result directories untouched.

If a test fails, find the first `not ok` line and the preceding `# Running`
line in the Bash output, or the failing case in the Python traceback.
Record the commit, local changes, OS, tool versions and failing assertion
in the handoff. Share only synthetic examples. For an interrupted real job,
see [saving a private copy](RESULTS.md#save-a-copy-after-an-interruption).

The next review should keep the runtime questions above open until there
is independent evidence for each. Record the platform, revision, scope and
outcome alongside any new results. See [contributor guidance](../CONTRIBUTING.md)
for the project layout and CI requirements.

## Recovery regression history

The original CLI checks returned 1 for each corrected fixture and printed
an uncertainty summary. They identified the latest interruption, counted
the archived partial file and warned about the malformed record while
retaining valid outcomes.

## Reproducing the original failures at `f0166eb`

Create a separate temporary folder for each case with an empty `nmap/`
subdirectory. Start each `.nmapReconFlow.events` file with these three lines.

```text
1|2026-12-14T00:00:01Z|run|start|type=Port
2|2026-12-14T00:00:02Z|Port|end|status=done;note=
3|2026-12-14T00:00:03Z|run|end|state=finished
```

Apply one change per folder and inspect each with
`bash nmapReconFlow.sh --recover <folder>`.

1. **High priority. A previous completion masks a later interruption.**
   Append `4|2026-12-14T00:00:04Z|run|start|type=Full`. The report exits
   0 and retains the first run's type. It should exit 1 and identify the
   unfinished latest run. See lib/recover.sh lines 50 to 55.
2. **High priority. An archived partial file is counted as complete in the summary.**
   Write the word `truncated` to `nmap/Port_testhost.nmap.partial.123`.
   The inventory labels it “saved” and the summary claims every file is
   complete with exit 0. It should flag the partial file and return 1.
   Compare lib/recover.sh lines 122 to 126 with lib/progress.sh lines 144 to 154.
3. **Medium priority. A malformed event interrupts the report.**
   Append `4|2026-12-14T00:00:04Z|||`. Bash exits 1 with
   `bad array subscript` at lib/recover.sh line 59. The checker should
   retain the readable records, warn about uncertainty and finish the report.
