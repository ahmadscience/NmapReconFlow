# NmapReconFlow roadmap

The items below are planned for future work. They have no assigned release
or delivery date. The [changelog](CHANGELOG.md) describes the current
development version and the changes that affect existing users.

## Planned features

| Feature | Current behavior | Planned change |
| --- | --- | --- |
| Paste a list of hosts | A list uses one entry per line. A comma-separated line can be skipped as invalid. | Accept commas, newlines or a mixture. Show the accepted count, duplicates and invalid entries before confirmation. |
| Discovery before service identification | In some modes, service identification can start before discovery finishes. | Separate the phases and limit service identification to ports confirmed open. Distinguish unknown results from closed ports. |
| Save progress during an interruption | Phase status is recorded when a phase ends. The [offline index](docs/RESULTS.md#was-the-original-work-finished) labels unfinished, skipped and unknown work from saved records. | Preserve partial results as work progresses and clearly label unfinished work in the text reports. |
| Recover from a crash | Existing resume support can skip phases recorded as complete. It cannot restore the exact point of interruption. | Show the last saved progress, what remains incomplete and whether recovery is available. Ask before continuing. |
| Pause and continue | There is no live pause control. Stopping a process can interrupt the current phase. | Add pause and continue controls with visible confirmation of the current state. |
| Adjust speed during a run | Speed is selected before the run. | Allow the user to slow down or speed up a running job and show when a change takes effect. |

## If a run stops today

Keep the original folder. [Save a private copy of existing text files](docs/RESULTS.md#save-a-copy-after-an-interruption)
before reusing it. You can [check a saved copy](docs/RESULTS.md#check-a-saved-copy) even if the original is missing.
You can also [recover matching text files](docs/RESULTS.md#recover-intact-files-from-a-backup)
from an interrupted backup. The helper cannot recover data that was never written. A complete copy can still contain an incomplete report.

## Give feedback

[Report confusing behavior](https://github.com/ahmadscience/NmapReconFlow/issues/new/choose)
with a fictional example and the wording you expected to see. Please keep
real addresses, logs and secrets out of public issues. Use the
[private reporting channel](SECURITY.md#reporting-a-problem) for security problems.
