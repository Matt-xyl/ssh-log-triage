# Ordered alert evidence without an in-memory event list

On a **generated 1,000,000-line fixture**, the process peaked at **23,842,816 bytes** of physical working set while producing **48,022,138 bytes** of JSON. The primary scratch database occupied **51,253,248 bytes**. This is a measured 93.84 MB input, **not a multi-gigabyte benchmark or a universal memory guarantee**.

```sh
python external_stream.py examples/auth.log --output checked.json
python bench_stream.py 100000
python -m unittest discover -s tests -v
```

The output has the same JSON fields, values, alert order and original evidence line numbers as the default analyzer for supported files; JSON whitespace differs. The reference remains simpler for small inputs. Neither tool proves an account was compromised. The default JSON **contains raw user, host and source identifiers**: keep it local. For an identity-minimized index, use the main branch's digest.

## How the storage model changes

Each input line is parsed once. SQLite indexes (host, source, user, UTC microseconds, original line). Within each group, an ordered event cursor and a separate failure cursor advance through the data, maintaining the live failure count and its left endpoint. A stored alert records two evidence endpoints, not a copied list of all earlier events. A timestamp/line index on alerts restores global order. The writer finally streams every evidence line from its indexed interval directly into the JSON array.

Input parsing and report writing do not accumulate a list of events, groups, alerts, rejected lines, or all the evidence for one alert in Python memory. SQLite uses a requested 2 MiB **page-cache target** (not a cap on the entire process); cursors, the interpreter, buffers and the current record also consume memory. Input lines longer than 65,536 decoded characters, newline included, are refused rather than split. Every supported timestamp has microsecond resolution. Traditional syslog still requires an explicit fixed year and offset. It cannot infer a year rollover: split a multiyear classic log by actual calendar year before running. ISO timestamps with explicit years retain their normal order across New Year.

Worst-case report size still depends on the number and length of evidence lists: the output is not guaranteed small. The database stores parsed identifiers on disk temporarily. Use `--scratch DIRECTORY` on a trusted volume. Temporary files are removed after a normal run, not securely erased; interruption or exhausted disk may leave a partial output or a scratch file. A named output must be new. As in the reference, a legitimate rejected authentication line gives exit code 2 with a usable coverage summary. On an input/I/O failure, do not use a partial report. This variant deliberately trades disk and indexed access for lower memory use rather than claiming it is always faster.

## Measured, separately

Fresh Python 3.11 processes on one Windows machine, with the included deterministic generator (29 interleaved groups, short inverted time blocks, periodic resets). Raw bytes are shown; elapsed time covers processing, not fixture generation. Peak working set includes the interpreter and generator. Scratch size is the **primary SQLite file at completion**, not a high-water measurement for the entire volume or an OS cache estimate.

| Input lines | Alerts | Input bytes | Peak process bytes | Primary scratch bytes | Report bytes | Seconds |
|---:|---:|---:|---:|---:|---:|---:|
| 10,000 | 1,798 | 938,348 | 21,954,560 | 528,384 | 446,639 | 0.19 |
| 100,000 | 18,180 | 9,383,666 | 23,519,232 | 5,148,672 | 4,657,835 | 2.20 |
| 1,000,000 | 181,801 | 93,836,942 | 23,842,816 | 51,253,248 | 48,022,138 | 23.09 |

The tests compare full decoded reports with the in-memory implementation on tied and out-of-order timestamps, a one-microsecond window boundary, classic timestamps with and without a year/offset, sixteen fixed-seed shuffled multigroup cases, and a dense burst in which one alert must retain all 1,201 source references.
