# SSH Log Triage

A small Python tool for checking SSH login logs. It flags repeated failed logins and cases where someone gets in after those failures. Each alert points back to the original line numbers, so you can open the log and check what happened yourself.

The idea is pretty simple. One failed login doesn't tell us much, since someone could've just mistyped their password. A bunch of failures close together is worth a look, especially if a successful login comes right after. That could still be the actual account owner getting their password right, though. The report gives you the sequence so you can look into it.

## Branches & Major Variants

| Variant | Result on synthetic evidence |
|---|---|
| [External ordering](https://github.com/Matt-xyl/ssh-log-triage/tree/variant/external-stream) | A 1,000,000-line input produced a 48.02 MB JSON report with a measured 23.84 MB peak process working set and a 51.25 MB SQLite spool. |
| [Redacted timeline](https://github.com/Matt-xyl/ssh-log-triage/tree/variant/redacted-timeline) | The two fixture alerts keep evidence lines 2–6 and 2–7 while hiding raw identities and absolute times in an offline HTML or text report. |


## Start with evidence, not identities

In the synthetic fixture, lines 2–6 contain the five failures that trigger the first alert. Line 7 is an accepted login in the same group and window. That supports a sequence, not a conclusion about who logged in. Run `python evidence_digest.py examples/auth.log` for just the rule, count, and source-line references, without copying account names, hostnames, addresses, or timestamps. Counts and line references can still be identifying to someone who has the source log; review before sharing. A nonzero rejected count means some authentication evidence was not usable.

## Try it

You'll need Python 3.11 or later. There aren't any extra packages to install. If you're on Windows, you can use `py -3.11` wherever the examples say `python`.

```sh
git clone https://github.com/Matt-xyl/ssh-log-triage.git
cd ssh-log-triage
python ssh_triage.py examples/auth.log
```

The example log is made up for this project. The usernames and addresses are just examples; none of it came from real login activity.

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

The tool won't overwrite an existing output file, which also keeps you from accidentally replacing a log with a report. Git ignores `reports/` and local `*.log` files; only the two made-up example logs are included. Reports still contain account names, hostnames and addresses, so have a look through them before sharing.

## What the rules count

Both rules group events by **host, source IP and username**. By default, it takes five failures within 300 seconds to trigger an alert, and that includes attempts exactly 300 seconds apart. IPv6 addresses are put into a consistent form before grouping. Events are sorted by their UTC timestamp, but the evidence still uses the original file line numbers. If timestamps are equal, file order decides which comes first.

| Rule | Trigger | How to read it |
| --- | --- | --- |
| `repeated_failures` | The group reaches the failure threshold | Possible password guessing; check the account and context |
| `success_after_failures` | A successful login follows at least the threshold number of recent failures in the same group | Check whether the successful login was expected |

You get one repeated-failure alert while a group stays at or above the threshold. It can alert again if the count drops below the threshold and builds back up. Any successful login resets that group's failure history, even if there weren't enough failures to trigger an alert. For the success rule, the same window is counted backwards from the successful login.

The priority labels suggest what to look at first. They aren't a measure of how likely an account is to be compromised. Also, a failure for an invalid user followed by a success needs a bit of care: the account could've been created between those events.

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

Unrelated lines count as ignored. If a line has a recognized SSH header and starts with `Failed` or `Accepted`, but the rest doesn't match a supported message, it counts as rejected. The JSON report lists those line numbers and the reasons. Check both counts, since zero alerts doesn't tell you much if no events were parsed in the first place. Formats without the supported header are ignored too, including raw Windows event exports and raw `journalctl -o json` output.

## Check the project

```sh
python -m unittest discover -s tests -v
```

Tests cover window boundaries, sorting, separate hosts/accounts/addresses, IPv6, timestamp assumptions, malformed input, alert reset behavior and output-file protection. GitHub Actions runs the suite on Windows and Linux with Python 3.11 and 3.13.

The [sample walkthrough](docs/investigation.md) goes through the alert and the lines behind it. There are also some [project notes](docs/project-notes.md) about the choices here and what could come next.

## Limits

This is a small offline learning project. It reads a local file and doesn't make network requests or change accounts. Parsed events are loaded into memory for sorting, so stick to small exports rather than a huge central log archive. It also assumes the timestamps and host labels in your log are trustworthy. The tool can't verify that for you.

These rules will miss distributed guessing, attempts spread across usernames, and attempts below your threshold. Duplicate records count as separate attempts because this format doesn't give us a reliable event ID. NAT can put unrelated users behind the same address, too. Password and public-key failures share a counter, so a client trying several keys can trigger an alert even when nothing suspicious is happening. A full SIEM would need more context, checks on incoming logs and broader coverage.

## Why this is useful to practise

[CISA recommends logging and monitoring to identify suspicious access](https://www.cisa.gov/audiences/small-and-medium-businesses/secure-your-business/use-logging-on-business-systems). This project takes a small part of that work and gives you something you can run, check and change. You can see the rule and the log lines behind each alert, including the assumptions that could make it wrong.

Repeated login failures relate to [MITRE ATT&CK T1110.001: Password Guessing](https://attack.mitre.org/techniques/T1110/001/). A success after those failures gives you something to investigate for possible [T1078: Valid Accounts](https://attack.mitre.org/techniques/T1078/). An alert on its own doesn't establish either technique.

MIT licensed. See [LICENSE](LICENSE).
