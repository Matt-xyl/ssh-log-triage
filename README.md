# SSH Log Triage

A small Python tool that reads an SSH authentication log and points out repeated login failures, including cases where a successful login follows those failures. Each alert includes the original line numbers so the finding can be checked against the log.

The idea is fairly simple. A failed login on its own tells us very little, since someone can mistype a password. Repeated failures within a short interval give us something to look at, and a successful login after those failures needs a closer check. It can still be the real account owner. The report keeps that distinction open.

## Try it

Python 3.11 or later is enough. There are no packages to install. On Windows, `py -3.11` can be used wherever these examples say `python`.

```sh
git clone https://github.com/Matt-xyl/ssh-log-triage.git
cd ssh-log-triage
python ssh_triage.py examples/auth.log
```

The bundled log is synthetic. Its usernames and addresses are examples, and it contains no captured login activity.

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

For a JSON report, create a local reports folder first:

```sh
mkdir reports
python ssh_triage.py examples/auth.log --format json --output reports/demo.json
python ssh_triage.py examples/auth.log --threshold 3 --window 120
python ssh_triage.py examples/traditional.log --year 2026 --utc-offset +00:00
```

Existing output files are refused so a report cannot overwrite a log. `reports/` and local `*.log` files are ignored by Git; only the two synthetic example logs are included. JSON reports still contain account names, hostnames and addresses, so review reports before sharing them.

## What the rules count

Both rules group events by **host, source IP and username**. The default threshold is five failures in an inclusive 300-second window. IPv6 addresses are normalized before grouping. Events are sorted by their UTC timestamp, while evidence keeps the original file line numbers. Equal timestamps use file order.

| Rule | Trigger | How to read it |
| --- | --- | --- |
| `repeated_failures` | The group reaches the failure threshold | Possible password guessing; check the account and context |
| `success_after_failures` | A successful login follows at least the threshold number of recent failures in the same group | Check whether the successful login was expected |

One repeated-failure alert is emitted while a group stays at or above the threshold. It can alert again after the count falls below the threshold and grows back. Any successful login resets that group's failure history, including a success below the threshold. The success rule uses the same window, measured backwards from the success time.

Priority labels are fixed triage suggestions. They do not measure the probability that an account was compromised. An invalid-user failure followed by success also needs care: an account could have been created between the events.

## Input and exit codes

Supported input is UTF-8 text with a host and `sshd[PID]:` or `sshd-session[PID]:` prefix, followed by `Failed` or `Accepted` password/publickey messages. Both IPv4 and IPv6 are accepted. Public-key fingerprint suffixes are accepted but are not copied into reports.

```text
2026-10-01T08:01:00Z lab-server sshd[101]: Failed password for admin from 203.0.113.20 port 45001 ssh2
Oct  1 08:01:00 lab-server sshd[101]: Failed password for admin from 203.0.113.20 port 45001 ssh2
```

ISO timestamps must carry `Z` or an offset. Traditional syslog has neither a year nor a timezone, so supply both explicitly with `--year` and `--utc-offset`. For a negative offset, use `--utc-offset=-05:00`. The year applies to every traditional timestamp in the file; split logs spanning New Year before using this format. A fixed offset does not account for daylight-saving changes.

| Exit | Meaning |
| --- | --- |
| `0` | Report completed; alerts may exist |
| `1` | Alerts exist and `--fail-on-alerts` was supplied |
| `2` | Read/write error, invalid settings, or rejected SSH authentication lines |

Unrelated lines are counted as ignored. Authentication messages with a recognized SSH header and a `Failed`/`Accepted` prefix but unsupported content are counted as rejected. JSON lists their line numbers and reasons. Check both counts: zero alerts with zero parsed events gives no evidence about login activity. Formats without the supported header are ignored, including raw Windows event exports and raw `journalctl -o json` output.

## Check the project

```sh
python -m unittest discover -s tests -v
```

Tests cover window boundaries, sorting, separate hosts/accounts/addresses, IPv6, timestamp assumptions, malformed input, alert reset behavior and output-file protection. GitHub Actions runs the suite on Windows and Linux with Python 3.11 and 3.13.

The [worked investigation](docs/investigation.md) follows the sample alert back to its evidence. The [project notes](docs/project-notes.md) explain the scope and a few next steps.

## Limits

This is an offline learning project. It reads a local file and does not make network requests or change accounts. It loads parsed events into memory to sort them, so use small exports rather than a large central log archive. Logs are assumed to have trustworthy timestamps and host labels; this tool cannot establish their authenticity.

The rules miss distributed guessing, attempts spread across usernames, and attempts below the configured threshold. Duplicate records count as separate attempts because there is no reliable event ID in this format. NAT can group unrelated users behind one address. Password and public-key failures share a counter, so a client offering several keys may produce a benign alert. A full SIEM would need more context, ingestion checks and broader coverage.

## Why this is useful to practise

[CISA recommends logging and monitoring to identify suspicious access](https://www.cisa.gov/audiences/small-and-medium-businesses/secure-your-business/use-logging-on-business-systems). This project takes one small part of that work and makes the rule, evidence and assumptions visible. It gives a reader something concrete to run and question.

Repeated authentication failures are related to [MITRE ATT&CK T1110.001: Password Guessing](https://attack.mitre.org/techniques/T1110/001/). The success rule provides context for investigating possible [T1078: Valid Accounts](https://attack.mitre.org/techniques/T1078/); a match alone does not establish either technique.

MIT licensed. See [LICENSE](LICENSE).
