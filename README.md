# SSH Log Triage

SSH Log Triage reads a local login log. It flags repeated failures and a successful login that follows a run of failures. Each alert includes the original line numbers so you can check the sequence against the file.

Someone who mistypes a password several times and then gets it right can produce the same sequence. The report can tell you where to look; you still need to check whether the successful login was expected.

## Branches & Major Variants

| Variant | Result on synthetic evidence |
|---|---|
| [External ordering](https://github.com/Matt-xyl/ssh-log-triage/tree/variant/external-stream) | A 1,000,000-line input produced a 48.02 MB JSON report with a measured 23.84 MB peak process working set and a 51.25 MB SQLite spool. |
| [Redacted timeline](https://github.com/Matt-xyl/ssh-log-triage/tree/variant/redacted-timeline) | The two fixture alerts keep evidence lines 2–6 and 2–7 while hiding raw identities and absolute times in an offline HTML or text report. |


## Read an alert

In the synthetic fixture, lines 2–6 contain the five failed attempts behind the first alert. Line 7 records a successful login in the same group and time window. Nothing in those lines identifies who used the account. Run `python evidence_digest.py examples/auth.log` to show the rule, count and line references without copying account names, hostnames, addresses or timestamps. Someone with the source log can still identify a sequence from its counts and line references. Check the digest before sharing it. A nonzero rejected count means the parser could not use some authentication evidence.

## Share only the counts

Run `python share_counts.py examples/auth.log` when a colleague needs totals without an event timeline. The [eight-field sample](examples/counts-only.json) contains no names, aliases, addresses, times, paths or evidence lines. It distinguishes no matches in the parsed records from no usable input. If the input was partly rejected, the report says so.

Use `--output counts.json` to create a new file. A rare count can still identify a known incident. See the [field guide and exit codes](docs/counts-handoff.md) before sharing a report.

## Try it

Use Python 3.11 or later; there are no extra packages to install. On Windows, substitute `py -3.11` for `python` in the examples.

```sh
git clone https://github.com/Matt-xyl/ssh-log-triage.git
cd ssh-log-triage
python ssh_triage.py examples/auth.log
```

The example log is fictional, including the usernames and addresses.

```text
SSH log triage
Events: 9 | Alerts: 2
Ignored lines: 1 | Rejected authentication lines: 0
[MEDIUM] repeated_failures host="lab-server" source_ip="203.0.113.20" user="admin"
  2026-10-01T08:01:00Z to 2026-10-01T08:03:00Z; failures=5
  evidence lines: 2, 3, 4, 5, 6
[HIGH] success_after_failures host="lab-server" source_ip="203.0.113.20" user="admin"
  2026-10-01T08:01:00Z to 2026-10-01T08:03:10Z; failures=5
  evidence lines: 2, 3, 4, 5, 6, 7
Alerts need investigation; a matching pattern does not prove a compromise.
```

If you want a JSON report, make a local reports folder first:

```sh
mkdir reports
python ssh_triage.py examples/auth.log --format json --output reports/demo.json
python ssh_triage.py examples/auth.log --threshold 3 --window 120
python ssh_triage.py examples/traditional.log --year 2026 --utc-offset +00:00
```

The tool refuses to overwrite an output file, so a report cannot replace your source log. Git ignores `reports/` and local `*.log` files except for the two fictional examples. Check reports for account names, hostnames and addresses before you share them.

## What the rules count

Both rules group events by host, source IP and username. By default, five failures within 300 seconds trigger an alert, including attempts exactly 300 seconds apart. The parser normalizes IPv6 addresses and sorts events by UTC timestamp, preserving file order for ties. Evidence references always point to the original file.

| Rule | Trigger | How to read it |
| --- | --- | --- |
| `repeated_failures` | The group reaches the failure threshold | Possible password guessing; check the account and context |
| `success_after_failures` | A successful login follows at least the threshold number of recent failures in the same group | Check whether the successful login was expected |

A group triggers one repeated-failure alert each time its count crosses the threshold. To trigger another, the count must first drop below it. A successful login resets the group’s failure history even if the count never reached the threshold. The success rule counts back from that login over the same window.

Priority indicates which alert to review first. It does not estimate the chance of compromise. If a success follows a failure for an invalid user, check whether someone created the account in between.

## Input and exit codes

The tool reads UTF-8 text with a host and an `sshd[PID]:` or `sshd-session[PID]:` prefix, followed by `Failed` or `Accepted` password/publickey messages. IPv4 and IPv6 both work. Public-key fingerprint suffixes are allowed, but they aren't copied into reports.

```text
2026-10-01T08:01:00Z lab-server sshd[101]: Failed password for admin from 203.0.113.20 port 45001 ssh2
Oct  1 08:01:00 lab-server sshd[101]: Failed password for admin from 203.0.113.20 port 45001 ssh2
```

ISO timestamps need `Z` or a UTC offset. Traditional syslog doesn't include a year or timezone, so you'll need to give both with `--year` and `--utc-offset`. For a negative offset, use `--utc-offset=-05:00`. That year applies to every traditional timestamp in the file, so split the log first if it crosses New Year. A fixed offset won't handle daylight-saving changes either.

| Exit | Meaning |
| --- | --- |
| `0` | Report completed; alerts may exist |
| `1` | Alerts exist and `--fail-on-alerts` was supplied |
| `2` | Read/write error, invalid settings, or rejected SSH authentication lines |

The parser ignores unrelated lines. If it recognizes the SSH header and the opening `Failed` or `Accepted` but cannot parse the rest, it records a rejected line and its reason in the JSON report. Check both counts when you see zero alerts: the file may have had no usable events. Raw Windows event exports and raw `journalctl -o json` output lack the supported header and count as ignored.

## Check the project

```sh
python -m unittest discover -s tests -v
```

Tests cover window boundaries, sorting, separate hosts/accounts/addresses, IPv6, timestamp assumptions, malformed input, alert reset behavior and output-file protection. GitHub Actions runs the suite on Windows and Linux with Python 3.11 and 3.13.

The [sample walkthrough](docs/investigation.md) follows an alert back to the log. The [project notes](docs/project-notes.md) explain the design choices and possible extensions.

## Limits

The tool reads a local file without making network requests or changing accounts. The default parser sorts events in memory, so use it for small exports. The report relies on the timestamps and host labels in the log and cannot verify either.

Distributed guessing, attempts spread across usernames, and counts below the threshold can go undetected. With no reliable event ID in this format, duplicate records count as separate attempts. NAT can put unrelated users behind one address. Password and public-key failures share a counter, so an ordinary client trying several keys can trigger an alert. A full SIEM would also need to validate incoming logs, collect more context and cover other events.

## Investigation references

[CISA recommends logging and monitoring to identify suspicious access](https://www.cisa.gov/audiences/small-and-medium-businesses/secure-your-business/use-logging-on-business-systems). Use the fixture to practice checking a rule against the underlying lines and deciding when its assumptions hold.

Repeated login failures relate to [MITRE ATT&CK T1110.001: Password Guessing](https://attack.mitre.org/techniques/T1110/001/). A success after those failures gives you something to investigate for possible [T1078: Valid Accounts](https://attack.mitre.org/techniques/T1078/). An alert on its own doesn't establish either technique.

MIT licensed. See [LICENSE](LICENSE).
