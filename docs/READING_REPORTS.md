# How to read an Nmap report

Open the [sample report](../tests/fixtures/Port_testhost.nmap) in another
tab. It contains a saved example for a fictional host called `testhost`.
Everything in this lesson is already on the page.

## Read the HTML report

Double-click `summary.html` to open it in your browser. The report works
offline. You can use **Print** in your browser to print it or save a PDF.
The file can contain private system information. Review it before sharing.

1. Start at **What finished?** The count includes only steps that finished
   during this run. If you see **Failed** or **Timed out**, read the
   explanation in that row. Some information may be missing.
2. Choose **Port results** to see what was recorded. **Unknown** means
   that detail was unavailable. An open port alone does not establish a
   vulnerability.
3. Choose **CVE references** to see references that need review. Check the
   source and the system owner's records before drawing conclusions.

On small screens each row becomes a vertical list. The outcome is always
written out, so you can also read the report in black and white. For a
technical view, keep the original XML files when available. The HTML summary
uses the same saved observations and step history as the Markdown report.

## Did the work finish?

Start with **What finished?** in `summary.html` or below the technical header in `summary.md`.
For example, an `All` report might say **Steps finished in this run: 1 of 8**.
The total depends on the scan type.

| Step | Outcome | How to read it |
| --- | --- | --- |
| Port | Finished | This step recorded a successful end. |
| Script | Time limit reached | Some details may be missing, even if a file exists. |
| Service | Skipped | Its discovery step did not run, so there were no confirmed ports to identify. |
| UDP_Service | Finished | It probed only the UDP ports that discovery recorded as exactly open. |
| Recon | No outcome recorded | There is no evidence that this step finished. |

**Failed** means a step returned an error. **Skipped** means the step did
not run. **Previously completed** means a prior result was reused. Only steps
that finished during this run count toward the total. A report can combine
current and older files if a folder was reused. A step can be marked
**Started, no finish recorded** after a stop, crash or power loss.

If a summary is missing, [preserve the saved files](RESULTS.md#save-a-copy-after-an-interruption)
before reusing the folder. A missing record tells you nothing about the state
of a port.

## What does an open port mean?

A port is a numbered endpoint for a network connection. In this example,
the computer accepted a TCP connection on port 443 when the report was made.

```text
PORT     STATE SERVICE
22/tcp   open  ssh
80/tcp   open  http
443/tcp  open  https
```

Read the last row from left to right.

| Column | What the report says | What remains unknown |
| --- | --- | --- |
| `443/tcp` | Port 443 using the TCP protocol | Whether UDP was checked |
| `open` | The endpoint accepted a connection | Whether it is still reachable today |
| `https` | HTTPS is the usual service for this port | Which application answered or whether its certificate is valid |

**Does an open port mean the computer is vulnerable?** No. A public website
normally accepts connections. Whether that is expected depends on the
computer's purpose and who should have access.

**What about `open|filtered`?** The report shows this as **open or filtered**.
The evidence could not distinguish those possibilities. Treat it as uncertain.

## Discovery and service identification

Discovery and identification are now separate stages, and the report groups
steps this way:

| Stage | Steps | What it establishes |
| --- | --- | --- |
| Discovery | Network, Port, Full, UDP | Which ports answered. |
| Service identification | Script, Service, UDP_Service | What software answered on ports that are exactly `open`. |
| Review | Vulns, Recon | CVE references and suggestions for a person to review. |

Only a port whose state is exactly `open` is probed for a service. A port in
any other state, including `open|filtered`, is reported as **uncertain** and is
not probed. A Service step whose discovery did not run is marked **skipped**,
not finished.

The Markdown and HTML reports have a **Discovery and service identification**
section with counts such as:

- **Confirmed open ports:** rows whose recorded state is exactly `open`.
- **Uncertain port states:** rows such as `open or filtered`.
- **Service identified by a probe:** version or banner text was recorded.
- **Name from the port number only (a guess):** nmap only mapped the number to
  a usual service name (for example, 443 to `https`) with no version text.
- **No service identification:** neither of the above was recorded.

The port table adds two columns:

| Column | Value | Meaning |
| --- | --- | --- |
| Observation | `confirmed` | The saved state is exactly `open`. |
| Observation | `uncertain` | The state is anything else, including `open or filtered`. |
| Service evidence | `probe` | Version or banner text is present. |
| Service evidence | `port_table` | Only the conventional name for that port number is known. Treat it as a guess. |
| Service evidence | `none` | No service name or version was recorded. |

An unlisted port was outside the scan or was not reported as open. The report does not say which. A port
number's usual service name is a convention, not an observation about the
software that answered. CSV and JSONL exports keep their existing columns for
compatibility; the extra facts appear in Markdown, HTML, JSON and YAML reports.

## What does a CVE reference mean?

A CVE is the public identifier for a reported software vulnerability.
The Markdown table tells you where a reference appeared. A match alone cannot
tell you whether the installed software has the affected code or a patch.
Ask the system owner to compare the installed version and patch history
with the vendor's advisory.

Older reports and the machine-readable `confidence` field can use labels
such as `confirmed` or `probable`. These labels reflect the source file.
They cannot establish that a vulnerability exists. An empty table also
cannot establish that a system is secure.

## How many ports did the report cover?

The line above the table says `997 closed tcp ports`. Add the three open
rows and you get **1,000 TCP ports**. The report says nothing about ports
outside that set. Scans by NmapReconFlow list only open ports, so a missing
row can mean closed, filtered or not checked. The final line counts hosts, so "1 host up" is consistent with three
open ports.

For UDP, nmap often cannot tell whether a port is open or filtered. Those rows
are shown as **open or filtered** and counted as uncertain. They are not probed
for a service and are not counted as confirmed open.

## Why does a campaign say "Unknown" or "0"?

In `campaign_summary.md`, each row describes an overall job. **Done** means
that no step failed or timed out. **Error** means that at least one did, or the
job stopped early. Open the individual `summary.md` for details and to see if a
step was skipped.

| Report value | Meaning |
| --- | --- |
| Unknown | The individual report is missing, its header is incomplete, or the required information is absent. |
| 0 | A readable report recorded no matching entries. This says nothing about checks that never finished. |
| 1 recorded open port | One row explicitly said `open`. An uncertain state such as `open or filtered` is excluded from this count. |
| 1 CVE reference | One CVE identifier was listed. Whether the issue applies still needs review. |

Older summaries can show an unknown open count because their headers did
not include port states. Keep the original files for context.

## What should I share if I need help?

Use a fictional example like this one. Omit real names, addresses, URLs,
usernames and command lines. Check the [privacy checklist](../SECURITY.md)
before sharing a screenshot or log.

[Back to the project](../README.md) · [Saved report reference](RESULTS.md)
