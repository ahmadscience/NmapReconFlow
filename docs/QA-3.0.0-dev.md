# Roadmap QA for 3.0.0-dev

Reviewed on 2026-12-14 at `f0166eb`, verified against GitHub master. The
pre-merge roadmap listed six items. All six have implementation changes.
Three recovery defects found in that commit are fixed in this revision.

| Original item | Evidence in the merge | Verification in this review |
| --- | --- | --- |
| Mixed host lists | lib/targets.sh | Implementation present. Input handling untested. |
| Discovery and service identification | lib/scans.sh and lib/report.sh | Fixture reports separate the stages and distinguish confirmed and uncertain results. Execution order untested. |
| Save progress | lib/progress.sh | Snapshot, event, state and partial file checks passed. |
| Crash recovery | lib/recover.sh | All three regression cases passed after the fixes. |
| Pause and continue | lib/control.sh and lib/timeout.sh | Implementation present. Terminal behavior untested. |
| Speed changes | lib/control.sh and lib/progress.sh | Implementation present. Live behavior untested. The roadmap limits changes to the next step. |

In a temporary archive with the fixes and regression tests applied, the Bash runner was restricted to
test_progress.sh, test_recover.sh, test_report.sh and test_campaign_report.sh.
All 125 assertions passed, including 10 new regression assertions. All 22 tests in tests/test_preserve_reports.py
passed. Bash syntax checks passed for the main script, library and test
shell files. No live scans or full end-to-end runs were performed.

The CLI also returned 1 and printed an uncertainty summary for each original
fixture. It identified the latest interruption, counted the archived partial
file and warned about the malformed record while retaining valid outcomes.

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
   unfinished latest run. See lib/recover.sh lines 50–55.
2. **High priority. An archived partial file is counted as complete in the summary.**
   Write the word `truncated` to `nmap/Port_testhost.nmap.partial.123`.
   The inventory labels it “saved” and the summary claims every file is
   complete with exit 0. It should flag the partial file and return 1.
   Compare lib/recover.sh lines 122–126 with lib/progress.sh lines 144–154.
3. **Medium priority. A malformed event interrupts the report.**
   Append `4|2026-12-14T00:00:04Z|||`. Bash exits 1 with
   `bad array subscript` at lib/recover.sh line 59. The checker should
   retain the readable records, warn about uncertainty and finish the report.
