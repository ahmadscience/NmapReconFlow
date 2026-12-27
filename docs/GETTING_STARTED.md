# Getting started with NmapReconFlow: your first Nmap scan

**Start in your browser.** [Read a sample Nmap report](READING_REPORTS.md)
and learn what an open port means. No installation or network access is
required for the example. Review [how to keep reports private](../SECURITY.md)
before sharing results.

Already have the project folder? Open a terminal there and type
`sh nmapReconFlow.sh --sample`. You should see **Offline sample** and a
single row for port 443. No administrator access or configuration is needed.

---

## What does it do?

You give NmapReconFlow a target (an IP address or a website name). It then:

1. finds which **ports** are open (the "doors" a computer has open to the network),
2. works out what **software** is running behind each open door, and its version,
   in a separate service-identification step,
3. looks up **known vulnerabilities (CVEs)** for that software,
4. can save follow-up suggestions for review,
5. writes a **report** you can read, and files other tools can use.

It runs [nmap](https://nmap.org) and other well-known tools for you, so you
don't have to remember dozens of commands.

> ⚠️ **Only scan systems you own or have written permission to test.**
> Scanning other people's computers or networks can be illegal. Good places to
> practise: your own machine (`127.0.0.1`), a virtual machine you set up, a lab
> such as Hack The Box or TryHackMe, or `scanme.nmap.org` (light scans only:
> Nmap's authors allow it).

---

## Step 1: Install

Pick your system. Copy each block into a terminal and press Enter.

### Kali Linux, Debian or Ubuntu

```bash
sudo apt update && sudo apt install -y git
git clone https://github.com/ahmadscience/NmapReconFlow.git
cd NmapReconFlow
sudo ./install.sh --with-deps
```

`--with-deps` installs core dependencies. You can skip installation entirely
for the [sample report lesson](READING_REPORTS.md).

### macOS

You need [Homebrew](https://brew.sh) first. Then:

```bash
brew install git bash nmap
git clone https://github.com/ahmadscience/NmapReconFlow.git
cd NmapReconFlow
sudo ./install.sh --with-deps
```

(macOS ships an old bash; `brew install bash` gets a new one. NmapReconFlow
uses it automatically.)

### Docker (any system)

```bash
git clone https://github.com/ahmadscience/NmapReconFlow.git
cd NmapReconFlow
docker build -t nmapreconflow .
```

Then run scans with `docker run --rm -it --net=host -v "$PWD:/output" nmapreconflow`
followed by the options shown below.

### Check it works

```bash
nmapReconFlow --version
```

You should see `NmapReconFlow v...`. If you skipped `install.sh`, use
`./nmapReconFlow.sh` from the project folder instead of `nmapReconFlow`
everywhere in this guide.

---

## Step 2: Your first scan

**Ready to stop?** Press Ctrl+C or answer **no** at the permission question.
The wizard starts a real network operation after confirmation. To practice
without contacting a system, use the [sample report](READING_REPORTS.md).
Follow-up suggestions are text only, even in unattended mode.

Just run it with no options:

```bash
nmapReconFlow
```

A guided setup asks you seven simple questions:

1. **What to scan.** Type `127.0.0.1` (your own machine) for a safe first try.
2. **What kind of scan.** Press Enter for "Standard".
3. **How fast.** Press Enter for "Normal".
4. **Run without more questions?** Press Enter (yes).
5. **Save summary.html?** Press Enter for a browser report. No extra software is needed.
6. **Folder for results.** Press Enter.
7. **Do you have permission?** Type `y`. It's your own machine.

Before it starts, it shows the real command, for example:

```
Running: nmapReconFlow.sh -H 127.0.0.1 -t Script -a --html
```

Next time you can type that command directly and skip the questions.
`nmapReconFlow --wizard` starts the guided setup again any time.

### Scan several targets at once

Paste a list after `-H`, or use `-f` with a file. Commas, spaces and newlines
all separate entries.

```bash
nmapReconFlow -H "10.10.10.5, 10.10.10.6 10.10.10.7" -t Port
nmapReconFlow -f targets.txt -t Script -a
```

Before any scan, it shows how many entries it read, which ones it accepted,
which ones it rejected and why, and which duplicates it removed. On a terminal
it asks `Continue with N targets? [Y/n]`; answer `n` and no folder is created.
With `-a` or piped input it prints the preview and continues. Answering `n`
exits 2. An empty list, or a list with no valid target, exits 1. Neither
creates a campaign folder. Only scan systems you own or have permission to test.

### Pause, continue and change speed

On a terminal, while a scan runs:

| Key | Action |
|-----|--------|
| `p` | Pause. The scan and its time limit freeze; saved files are unchanged. |
| `c` | Continue. |
| `1` / `2` / `3` | Stealth / normal / aggressive. The change applies to the next nmap step. |
| `?` | Show the keys and the cost of each speed. |
| `q` | Stop. The current step stays unfinished and saved files are kept. |

Controls need a real terminal. They are off with `-a`, when input is piped and
for parallel campaigns (`-P 2` or more). `Ctrl+C` is a stop, not a pause.

---

## Step 3: Look at the results

Results go in a folder named after your target (e.g. `127.0.0.1/`).

| Open this | What it is |
|-----------|------------|
| `summary.md` | **Start here.** Read [What finished?](READING_REPORTS.md#did-the-work-finish) for each step's outcome and any gaps. |
| `summary.html` | [Offline browser report](READING_REPORTS.md#read-the-html-report) with step outcomes and explanations. Double-click to open it. |
| `exports/urls.txt` | Every website found, one per line |
| `exports/services.csv` | All open ports and software, opens in Excel/LibreOffice/Numbers |
| `recon/` | Supporting files, such as a list of web URLs |

Or browse the results with the built-in explorer:

```bash
nmapReconFlow --explore 127.0.0.1
```

It shows a summary and a menu. Type a number and press Enter:

```
  1) summary     2) hosts      3) ports       4) services
  5) urls        6) vulns      7) recon files 8) recommended commands
  9) show file  10) search    11) filter ports  e) rebuild exports   q) quit
```

- **3) ports** lists every open port and what's running on it.
- **6) vulns** lists known vulnerabilities (CVE numbers you can search online).
- **8) recommended commands** shows the next commands an expert would try.
- **q** quits.

---

## Step 4: Choose the right scan

| Scan type (`-t`) | What it does | Time | Use it when |
|------------------|--------------|------|-------------|
| `Port` | Finds open ports | ~15 s | You want a quick look |
| `Script` | Ports + software versions | ~5 min | **Good default** |
| `Full` | All 65,535 ports; software details follow on the open extras | ~5-10 min | Things might hide on unusual ports |
| `Vulns` | Looks up known vulnerabilities | ~5-15 min | You want CVE references to review |
| `Recon` | Standard scan + suggestions for review | varies | Websites and services to dig into |
| `All` | Everything, including UDP | ~20-30 min | You want the full picture and can wait |
| `UDP` | UDP ports (needs `sudo`); details on the open extras | ~5 min | DNS, SNMP and similar services |
| `Network` | Finds live machines on the network | ~15 s | You don't know what's on the network yet |

---

## Copy-paste recipes

```bash
# The full picture, no questions asked (-a = autopilot)
nmapReconFlow -H 10.10.10.5 -t All -a

# Same, with a browser-friendly report
nmapReconFlow -H 10.10.10.5 -t All -a --html

# Several targets: paste a list, or put them in targets.txt
nmapReconFlow -H "10.10.10.5, 10.10.10.6 10.10.10.7" -t Port -a
nmapReconFlow -f targets.txt -t Script -a

# A whole network range
nmapReconFlow -H 192.168.1.0/24 -t Port -a

# Slow and quiet
nmapReconFlow -H 10.10.10.5 -t Script -a --profile stealth

# Fast (labs and CTFs)
nmapReconFlow -H 10.10.10.5 -t All -a --profile aggressive

# Save results in a folder you choose
nmapReconFlow -H 10.10.10.5 -t Script -a -o my-results

# Never touch certain machines (IPs, ranges or names in skip.txt)
nmapReconFlow -H 192.168.1.0/24 -t Port -a -x skip.txt

# Compare two scans: what's new, what closed?
nmapReconFlow --diff old-results new-results

# Preview settings offline, without scanning
nmapReconFlow -H 10.10.10.5 -t All --dry-run
```

`nmapReconFlow --help` lists every option.

---

## If a run stops

Keep the folder. Ask what happened without changing anything:

```bash
nmapReconFlow --recover results/10.10.10.5
```

It shows the last saved time, each step's outcome, complete or partial nmap
files, and whether you can continue. Exit code 0 means every recorded step
finished, 1 means something is unfinished or uncertain, and 2 means the folder
cannot be read. `progress.md` in the same folder shows the same facts during
and after a run.

To continue, use the same command plus `--resume`:

```bash
nmapReconFlow -H 10.10.10.5 -t Script --resume
```

It shows what will run again and asks `[y/N]` on a terminal before contacting
the target. Finished steps are reused. An unfinished nmap file is kept as
`<name>.partial.<timestamp>`. Recovery reads saved records only; it cannot
restore data that was never written. For a campaign, resume each target
separately with `-H <host> -t <type> -o <campaign>/<target> --resume`.

---

## Troubleshooting

If the program stopped unexpectedly, [save a private copy of existing results](RESULTS.md#save-a-copy-after-an-interruption) before reusing the folder.
If you only have a backup, [recover intact files](RESULTS.md#recover-intact-files-from-a-backup)
and open `RECOVERY.txt` to see which files were saved.

| You see | Do this |
|---------|---------|
| `command not found: nmapReconFlow` | Run `sudo ./install.sh` from the project folder, or use `./nmapReconFlow.sh` |
| `requires bash 4.3+` (macOS) | `brew install bash` |
| `Nmap is not installed` | Kali/Debian/Ubuntu: `sudo apt install nmap`. macOS: `brew install nmap` |
| `No follow-up tools ran` | Expected. Suggestions are saved as text. Never paste untrusted text into a terminal. |
| `Local config requires explicit consent` | Move the local settings file aside if you do not recognize it. Review the [configuration guide](../README.md#configuration). |
| `has been retired` | See the [upgrade notes](../CHANGELOG.md) for the settings to remove. |
| UDP phase says `skipped (needs root)` | Run with `sudo`, or run `sudo -v` first |
| `Invalid target` | Check for typos: an IP looks like `10.10.10.5`, a name like `example.com` |
| `Host is likely running ...` looks wrong | It's a guess from network behaviour; the script scan's result is more reliable |
| `Unsupported exclusion entry` | Use IP addresses, CIDR ranges or names in the `-x` file. Write `10.0.0.1-5` as separate addresses. Nothing was scanned. |
| `Reusing ... from an earlier run` | The folder already holds this result. Choose a new folder with `-o` for a fresh scan. |
| No open ports found | The target may be off, or blocking scans: try `-t Full`, check the IP, check your VPN |
| The program stopped unexpectedly | Keep the folder. [Copy the saved files](RESULTS.md#save-a-copy-after-an-interruption). A phase that had not finished may have only partial results. |
| A pasted target was rejected | Read the reason in the preview (for example `host:port` or `http://`). Fix that entry and run again. Commas, spaces and newlines are all valid separators. |
| I cannot find pause or speed controls | They need a terminal and are off with `-a`, pipes and parallel campaigns. Check that the header shows the key line, or run without `-a` in a normal terminal. |
| `--recover` exits 1 | Something is unfinished, failed, skipped or uncertain. Read the listed steps and partial files. Use `--resume` only if you intend to contact the target again. |
| The Script/Standard scan takes ~2 minutes on one port | Normal: nmap couldn't recognise the software there, so it tries all ~30 of its identification probes and waits a few seconds for each. Recognised services take seconds |

More detail: [PLATFORMS.md](PLATFORMS.md) (setup and troubleshooting per
system), [RESULTS.md](RESULTS.md) (explore and diff),
[EXPORTS.md](EXPORTS.md) (using the results with other tools).

---

## Words you'll see

| Word | Meaning |
|------|---------|
| **Port** | A numbered "door" on a computer. Web servers usually use 80/443, SSH uses 22. |
| **Open port** | A door that answers: some software is listening there. |
| **Service** | The software behind a port (e.g. `http`, `ssh`). |
| **Version** | Which release of that software, e.g. `OpenSSH 8.2`. Old versions often have known bugs. |
| **CVE** | A public ID for a known vulnerability, e.g. `CVE-2021-41773`. Search it online to learn more. |
| **Recon** | Reconnaissance: gathering information about a target. |
| **TCP / UDP** | Two kinds of network traffic. Most services use TCP; some (DNS, SNMP) use UDP. |
| **Autopilot (`-a`)** | Run everything without asking questions. |
| **Profile** | Speed setting: `stealth` (slow, quiet), `normal`, `aggressive` (fast, loud). |
| **Campaign** | Scanning several targets in one go (`-H "a, b"` or `-f targets.txt`). |
| **Progress file** | `progress.md`, a plain-text snapshot of what started, finished or was skipped. |
| **Recovery** | A read-only check of saved records with `--recover`. It does not scan or restore unwritten data. |
| **Resume** | Continuing with `--resume`. Finished steps are reused; it asks before new traffic. |
| **nmap** | The scanner NmapReconFlow is built on. |
