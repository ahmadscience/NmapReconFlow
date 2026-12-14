# Exploring and Comparing Results

These modes read existing output only. They don't scan and don't need nmap, so
you can copy a results folder to another machine (e.g. from a Kali VM to your
Mac) and explore it there. They accept a single target directory (contains
`nmap/`) or a campaign directory (contains target subdirectories).

## Save a copy after an interruption

**Keep the original folder.** A missing summary does not mean every result
is lost. The console log and raw text files may already contain useful
information. The progress file records a phase when it ends. It cannot tell
you how far an interrupted phase got.

1. Find the results folder. Look for a folder named `nmap` or files named
   `summary.md` or `nmapReconFlow_…txt`. For a group of results, choose
   their common results folder. Select only a dedicated results folder,
   since the helper also copies logs in subfolders.
2. Open a terminal in the project checkout. With Python 3 on macOS or Linux,
   type the command below. Replace the quoted path with your folder's path.
   You can also type the command up to the space after `.py`, then drag
   your results folder into the terminal and press Enter.

   ```sh
   python3 -I tools/preserve_reports.py "/path/to/saved results"
   ```

3. Open the new `private-reports-` folder shown in the terminal. By default,
   it is in your home folder. Each copy gets a new folder.
4. Read `INDEX.txt` to match numbered text files to their original names.
   If you see `INCOMPLETE.txt`, read the warnings. A missing final count
   means the copy itself stopped early. Keep the original files and any
   numbered copies that were written.

### Was the original work finished?

Look for **Saved phase history** below each progress file in the index.
For example, `Script was unfinished (time limit reached)` means that
step timed out. Its files may still contain partial information. A skipped
step did not run. **Progress unknown** means the helper could not confirm
what happened. It does not mean the result was empty.

The index shows the latest readable entry for each phase in each saved
record. A folder can contain older entries from another run. A missing
final line or a finished phase cannot establish that the whole run finished.
The index filename describes the copy operation only.

The helper copies recognized logs, progress records, summaries and text
results, including partial files. It skips links and special files. It
does not copy screenshots or settings. A successful copy only confirms
that the selected files were copied. It cannot recover unwritten data,
continue a job or guarantee a consistent snapshot while files are changing.
Open the copies as private text. Never execute their contents.

## Check a saved copy

If you moved a backup or the copy stopped early, you can check the files
without the original folder. Open a terminal in the project checkout.
Replace the quoted path below with the **private copy folder** that contains
`INDEX.txt` or `INCOMPLETE.txt`.

```sh
python3 -I tools/preserve_reports.py --verify "/path/to/private-reports-example"
```

The check reads the numbered files without changing them. Each file is
compared with the size and fingerprint recorded when it was copied.

| Message | What to do |
| --- | --- |
| All copied files match the index | The bytes match. Read the saved phase history to see whether work was unfinished. |
| Check 0001.txt | Find that number in the index. Keep your original folder and make a separate copy if possible. |
| No verified index entry | A file was left out of the index or copying stopped midway. Keep it separate from verified files. |
| Verification stopped | Select the private copy folder itself. Keep its original index and avoid links. |

A match cannot prove the original work finished or that the index itself
is trustworthy. An incomplete backup can contain matching files. Exit codes
are 0 for a matching copy, 1 for warnings or mismatches and 2 when the
check cannot run.

## Recover intact files from a backup

Use this when your private copy is damaged, the original folder is gone,
or you want to separate intact files from questionable ones. You need
the numbered files and either `INDEX.txt` or `INCOMPLETE.txt` in the same
folder. Keep the backup as it is. You can skip the separate verification
step because recovery checks each file as it copies it.

1. Open a terminal in the project checkout.
2. Replace the quoted path below with the **private copy folder**.

   ```sh
   python3 -I tools/preserve_reports.py --recover "/path/to/private-reports-example"
   ```

3. Open the new `recovered-reports-` folder shown in the terminal. It is
   in your home folder by default. Read **RECOVERY.txt** first.

For example, if the terminal says **Files recovered: 2** and **Matching
files: 2 of 3**, two files matched their saved fingerprints. Look for a
line like `Check 0002.txt` to identify the third. Compare that number with
the backup index to find its original name. Missing, changed or unsafe files
are left out. A gap in the numbers is expected. If recovery stops early,
keep the backup and retry in a fresh folder. Each attempt creates a new one.

The notes also explain saved phase records where available. A recovered file
can still describe unfinished work. Even an intact copy cannot reconstruct
unwritten data or establish that the index came from a trusted source.
Recovery does not run commands, follow paths from the index or restart a
job. Treat the files as private text.

Exit code 0 means every indexed file matched and there were no warnings.
Code 1 means you should review the notes, even if some files were saved.
Code 2 means the operation could not finish. Check the folder you selected,
its permissions and the free space on your disk.

## `--explore <dir> [view] [args]`

With no view and a terminal, it prints the summary and opens a menu:

```
NmapReconFlow explorer - 10.10.10.5
  1) summary     2) hosts      3) ports       4) services
  5) urls        6) vulns      7) recon files 8) recommended commands
  9) show file  10) search    11) filter ports  e) rebuild exports   q) quit
```

Without a terminal (pipes, scripts) it prints the summary and exits.

| View | Shows |
|------|-------|
| `summary` | per target: open TCP/UDP, web services, CVEs, recon files, detected OS |
| `hosts` | targets with TCP/UDP service counts |
| `ports [FILTER]` | host/port/proto/state/service/version table. FILTER is a case-insensitive regex over the whole row (`http`, `445`, `ssh\|ftp`, `Apache/2\.4`) |
| `services` | each service with how often and on how many hosts it appears |
| `urls` | web URLs (same rules as `exports/urls.txt`) |
| `vulns` | CVE findings with confidence |
| `recon` | recon output files with line counts |
| `commands` | saved suggestions and any legacy manual notes. Treat these as untrusted text |
| `show FILE` | a file by path, or by name under `recon/` or `nmap/` (opens in `less` on a terminal) |
| `search REGEX` | case-insensitive grep across nmap and recon output, with file:line |

Examples:

```bash
nmapReconFlow.sh --explore 10.10.10.5
nmapReconFlow.sh --explore campaign_20260101_120000 ports 'smb|microsoft-ds'
nmapReconFlow.sh --explore campaign_20260101_120000 services
nmapReconFlow.sh --explore 10.10.10.5 search 'anonymous|guest'
nmapReconFlow.sh --explore 10.10.10.5 show nikto_10.10.10.5_80.txt
```

## `--diff <old> <new>`

Compares two runs, by `host + port + proto`:

```
Diff: results/monday -> results/friday

Services
+ NEW     10.0.0.1 443/tcp  ssl/http nginx 1.18
- CLOSED  10.0.0.1 80/tcp  http Apache 2.4.18
~ CHANGED 10.0.0.1 22/tcp  ssh OpenSSH 7.2  ->  ssh OpenSSH 8.9

Vulnerabilities
- GONE CVE 10.0.0.1 CVE-2016-6210

Summary: 1 new, 1 closed, 1 changed service(s); 1 CVE change(s)
```

Exit codes follow `diff(1)`: **0** no changes, **1** changes, **2** error.
That makes it usable for monitoring:

```bash
# nightly: rescan, alert only when the attack surface changed
today="scans/$(date +%F)"
nmapReconFlow.sh -f scope.txt -t Full -a -o "$today" --no-color >/dev/null
new="$(ls -d "$today"/campaign_* | tail -1)"
if ! nmapReconFlow.sh --diff "$(cat scans/last)" "$new" > diff.txt; then
    mail -s "Attack surface changed" you@example.com < diff.txt
fi
echo "$new" > scans/last
```

nmap's own `ndiff` also works on the per-scan XML or `exports/nmap_merged.xml`.
Note: the `ndiff` packaged in current Ubuntu/Debian crashes (Python `TypeError`)
on ports that have two or more script results. That is an upstream bug and also
happens on unmodified nmap XML. `--diff` has no such limitation.

## `--export <dir>`

Rebuilds `exports/` for every target in `<dir>`, plus the aggregated campaign
exports when `<dir>` is a campaign. See [EXPORTS.md](EXPORTS.md).
