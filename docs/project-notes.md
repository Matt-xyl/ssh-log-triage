# Project notes

The question here is pretty small: does this log have a login sequence worth looking into? Keeping it small means you can check the result yourself by reading the lines behind the alert. Five failures can mean different things on different systems, so you can change the threshold. The default just gives the example somewhere to start.

The host is part of each group because the same username and source address can show up on several machines. Times are converted to UTC before they're compared. Traditional syslog needs a year and timezone supplied separately, since guessing from today's date could put an old event in the wrong year. Sorting helps if the export is out of order, but it won't fix a host with the wrong clock.

The JSON report points to line numbers instead of copying whole log lines. That keeps some log content out of the report, though you'll still need the source file to investigate it. If an authentication message gets rejected during parsing, the tool returns exit code 2. It can still produce a report, but you should know that part of the input wasn't read successfully.

## Things to try next

- Add a rule for one address trying several usernames, with its own tests and notes on false positives.
- Try a parser for exported Windows events that still points back to the evidence.
- Run the same made-up sequence through a SIEM lab and compare the results, including how parsing and thresholds affect them.

Before adding more, try moving one attempt in the sample just outside the time window. Check what changes and whether you can explain why. It's a small change, but it's a useful way to see how the detector works.
