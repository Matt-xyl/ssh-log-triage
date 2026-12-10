# An incident timeline you can read without copying identifiers

On the bundled simulated log, **two alerts refer to the same group**. The first spans 0:00 to 2:00 and points to lines 2–6. The second ends at 2:10 and adds line 7. That is enough to find the original evidence without copying the account, host, address, absolute time or raw log messages into the share view.

Download and open the [sample HTML](examples/timeline.html) locally, or read the [equivalent plain-text report](examples/timeline.txt) in GitHub. All inputs in these examples are synthetic.

```sh
python timeline.py examples/auth.log --output timeline.html
python timeline.py examples/auth.log --format text --output timeline.txt
python -m unittest discover -s tests -v
```

## What stays and what goes

- Three separate alias tables are local to the current report. Repeated appearances of the same host, source, or account use the same alias within that report. Aliases do not identify the same entity across reports. No lookup key is exported.
- Each alert gives its start/end **relative to the earliest evidence used by an alert**, its group aliases, and its original evidence line numbers. Relative durations need not reveal a wall-clock time. No IP address, username, hostname, raw message, input filename or absolute timestamp is embedded in the share view.
- Group patterns, ordering, relative times, and line numbers still leak information. Someone with access to another copy of the log might re-identify them. Redaction is not anonymization. Check who can see the source before sharing.
- HTML is static and self-contained, with escaped text, no scripts, no fonts or remote assets, and a restrictive content policy. Headings and ordered alert cards work without color or a mouse. Tab to a source-line disclosure and press Space or Enter to read the evidence; plain text presents every line reference expanded. No-alert reports still display ignored/rejected counts.
- This branch uses the small-reference analyzer in memory. It does **not** promise the memory behavior of the separate external-stream branch. New output files only; a report that includes rejected authentication records returns status 2.
