# NmapReconFlow quality audit

Reviewed 14 December 2026 against commit `faf7130` on `master`. This is a
snapshot of repository code, public GitHub activity and offline tests. It
does not certify the safety of third-party tools or live network behavior.

## Changes from this review

| Priority | Evidence and impact | Local change and verification |
| --- | --- | --- |
| Critical | The loader sourced Bash from the working directory before opening saved results. Its line filters could admit executable shell syntax. | Parse known settings as data, validate their format and ignore local config in offline views. Reject implicit local settings for new runs. Tests cover invalid input, unknown keys and local files. |
| High | A missing explicit config silently fell back to other settings. Config values could disable a requested preview or replace exclusions. | Stop with status 2 for config errors. Preserve an active dry run and a supplied exclusion file. Unit tests cover both. |
| High | The wizard rebuilt arguments and silently dropped other options. | Reject mixed wizard options before prompting. Tested flags on either side of the wizard option. |
| High | Local results were visible in Git status. The Docker context allowed private files and default permissions depended on the user's shell. | Added ignore rules, restricted the build context to application files and set a private creation mask. Existing reports remain untouched. |
| Medium | The documented installer was tracked as mode 100644. Help returned status 1 on success. | Restored executable mode. Tested help status and a missing argument separately. |
| Medium | A long feature list preceded the reference. Readers had to install tools to follow the first lesson. | Collapsed the feature history and added a [browser-only lesson](READING_REPORTS.md) based on a tracked fixture. |

**Migration.** Review [configuration changes](../README.md#configuration)
before upgrading. Shell expansions and custom variable names are unsupported.
Keep personal settings in your home directory. Explicit local configs require
`-c`. Keep private output outside the checkout, including custom output paths.

## Follow-up review on 14 December 2026

### High priority

- **Generated shell execution removed.** The legacy launcher now exits
  with a migration message. Generated recommendations are written to a
  review file. No generated text is passed to Bash. The automatic follow-up
  runner, active probes during recommendation generation, dynamic CMS
  parsing and credential command generation were removed. Existing result
  folders may still contain old commands. Treat all saved output as untrusted.
- **Settings and cancellation checked.** Offline preview stops before DNS,
  ping, output creation and notifications. Tests cover CLI, environment
  and config previews, duplicate keys, exclusion conflicts, retired switches,
  a mistyped option, wizard cancellation and end of input. Tests also verify
  that generated shell syntax stays literal and that the recommendation
  writer rejects a symlink at the report filename. These checks do not
  guarantee the safety of arbitrary existing directory trees.
- **Reporting enabled.** GitHub now exposes [public Issues](https://github.com/ahmadscience/NmapReconFlow/issues)
  and [private vulnerability reporting](https://github.com/ahmadscience/NmapReconFlow/security/advisories/new).
  Verified both settings through the API and checked the signed-out pages.
  GitHub requires sign-in to file a report. No existing issues were returned.
  The local issue form includes a privacy checklist and a private contact link.
  GitHub reads the form from the default branch.

### CI and installation

The [previous master run](https://github.com/ahmadscience/NmapReconFlow/actions/runs/42638203134)
passed. GitHub annotations for the [cancelled macOS job](https://github.com/ahmadscience/NmapReconFlow/actions/runs/42634166987/job/129217822067)
reported hosted runner capacity problems before any test step began.
Timeouts are unchanged. The workflow now allows manual reruns, grants
read-only repository access and fails on unsuppressed ShellCheck warnings.
All three SC2155 findings were fixed.

The installer has a `--no-link` option for isolated installs. A temporary
install under a path with spaces passed the help and version checks through
a temporary symlink. The system command was left untouched.

### Release pending

The project now identifies this checkout as **3.0.0-dev** because the
legacy launcher and execution behavior changed. A test checks the version
against the [changelog](../CHANGELOG.md). There is no published 3.0 release.
Before tagging, review the migration notes, verify the changes in the full
CI matrix, and confirm the public issue form after merge. Publish release
notes for the tested commit only.

## Beginner experience

The [sample lesson](READING_REPORTS.md) explains how to read the supplied
fixture. `sh nmapReconFlow.sh --sample` displays a shorter offline example
without loading configuration or requiring Nmap. The README links to both
support channels and the migration notes. Search ranking and AI citations
were not measured.

## Saved text and remaining work

The [offline copy helper](RESULTS.md#save-a-copy-after-an-interruption)
preserves recognized files already on disk, including partial text. The
index records the original paths, byte counts and SHA-256 digests. The
[offline checker](RESULTS.md#check-a-saved-copy) compares files to this index.
Offline tests cover recovery, integrity checks and error handling. The [roadmap](../ROADMAP.md)
separates future features from existing phase completion records.

## Local verification

On macOS with Bash 5.3.20 all **268 offline assertions passed**. Process
inspection was required for the existing process-group test. Bash syntax
checks, both CI ShellCheck gates, YAML parsing and local Markdown file links
passed. The sample also ran under the system shell. The local review did not run live scans, Linux jobs or Docker builds.
See [GitHub Actions](https://github.com/ahmadscience/NmapReconFlow/actions/workflows/ci.yml) for CI results.
