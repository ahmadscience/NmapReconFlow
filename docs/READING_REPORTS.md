# How to read an Nmap report

Open the [sample report](../tests/fixtures/Port_testhost.nmap) in another
tab. It contains a saved example for a fictional host called `testhost`.
Everything in this lesson is already on the page.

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

## How many ports did the report cover?

The line above the table says `997 closed tcp ports`. Add the three open
rows and you get **1,000 TCP ports**. The report says nothing about ports
outside that set. The final line counts hosts, so “1 host up” is consistent
with three open ports.

## What should I share if I need help?

Use a fictional example like this one. Omit real names, addresses, URLs,
usernames and command lines. Check the [privacy checklist](../SECURITY.md)
before sharing a screenshot or log.

[Back to the project](../README.md) · [Saved report reference](RESULTS.md)
