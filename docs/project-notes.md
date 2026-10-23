# Project notes

The main question is whether a short log export contains a login sequence worth investigating. Keeping that question small makes it possible to check the result by reading the same lines that produced the alert. The threshold is adjustable because five failures can mean different things on different systems; the default is a starting point for the example.

Grouping includes the host because the same username and source address can appear on several machines. Time is converted to UTC before comparison. Traditional syslog needs explicit date context because guessing a year from the computer's current date can place old events in the wrong year. Sorting helps when an export arrives out of order, although it cannot fix inaccurate clocks.

The JSON report contains line numbers rather than raw log lines. This reduces how much log content gets copied into a report, while the source file remains necessary for investigation. Rejected authentication messages return exit code 2 because an incomplete parse should be visible even when the tool can still produce a report.

## Possible next work

- Add a separate rule for one address trying several usernames. Give that rule its own tests and false-positive discussion.
- Add a Windows event parser that reads exported events and keeps the same evidence trail.
- Compare findings with a SIEM lab using the same synthetic sequence, then explain differences in parsing and thresholds.

Before extending the project, try changing the sample so that one attempt falls just outside the window. Explain why the result changes. Being able to explain that boundary is part of understanding the detector.
