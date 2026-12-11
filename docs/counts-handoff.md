# Sending counts without sending a timeline

If a colleague needs alert totals but not the lines behind them, run the command below. It reads the repository's fictional example locally and writes an eight-field JSON object to standard output.

```sh
python share_counts.py examples/auth.log
```

It reports 9 parsed events and 1 ignored line. No authentication line was rejected. Both rules matched once. The counts refer to alerts, not to people. The same set of failures can contribute to both rules.

For a new file in a directory you control:

```sh
python share_counts.py examples/auth.log --output counts.json
```

The program will not overwrite a file. It writes a temporary report containing only the projected counts, then creates the final name with a hard link. If the filesystem will not permit that operation, it refuses the file export. You can inspect the report on standard output instead. If the operating system interrupts cleanup, a counts-only temporary file may remain in the destination folder. Protect that directory using the operating system's permissions. Files produced by the original triage and evidence-digest commands have different privacy properties.

## Eight fields

| Field | Meaning |
|---|---|
| `schema` | Always `ssh-triage-counts-v1`. |
| `coverage` | `usable` if at least one event parsed without recognized authentication rejections; `partial` if at least one parsed and at least one was rejected; `no_usable_input` if none parsed. |
| `matches` | `present` or `none_in_parsed` when there are parsed events. With none it is `not_assessed`. |
| `parsed_events` | Number of accepted **records**, including both failed and successful authentication events. |
| `ignored_lines` | Count of lines outside the expected authentication header or message pattern. |
| `rejected_auth_lines` | Recognized authentication lines that could not be interpreted. |
| `repeated_failure_alerts` | Count of alerts from the repeated-failures rule. |
| `success_after_failure_alerts` | Count of alerts from the success-after-failures rule. |

The handoff uses the original parser's default five-failure threshold and inclusive 300-second window. Those settings are fixed here so two reports use the same rule. For traditional syslog text supply `--year` and `--utc-offset` as for the full report. Their values do not appear in the handoff.

## Read the status before using a zero

| Exit | What was produced |
|---:|---|
| 0 | A report on at least one usable event with no recognized rejected authentication lines. Matches may or may not exist. |
| 2 | A partial report. Read its counts as applying to the parsed portion only. |
| 3 | A report with no usable events. Empty, ignored-only and rejected-only inputs all use this exit; their counters differ. |
| 4 | The command could not finish. It never prints the input or output name, bad argument, rejected line or original exception. Check the input, options and destination on the same machine. |

An ignored record may have an unsupported format. Even exit 0 cannot establish that every relevant event was present or that a system was safe. Raw lines, file paths, usernames, hostnames, addresses, aliases, absolute and relative times, evidence references, and per-group records are excluded from the JSON. Unknown rule names and inconsistent internal counts cause a refusal rather than new output fields.

Counts can still identify a small incident to someone who already knows its timing or context. There is no noise, suppression or anonymity guarantee. Choose the recipient accordingly. File names you choose, shell histories, file metadata, process listings and operating-system diagnostics are outside the report. The original parser handles identifiers and timestamps in process memory; this feature changes the export, not input handling or memory use.

[Sample JSON](../examples/counts-only.json) · [Full report walkthrough](investigation.md).
