"""Make a local, counts-only handoff from one SSH text export."""
import argparse
import json
import os
from pathlib import Path
import tempfile

RULES = ("repeated_failures", "success_after_failures")


class CountsError(Exception):
    """Do not put identifying values in a public error."""


class PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's normal message interpolates invalid values and maliciously named paths.
        raise CountsError


def nonnegative(value):
    if type(value) is not int or value < 0:
        raise CountsError
    return value


def counts_only(report):
    """Project onto fixed keys. Never render arbitrary keys, strings or nested records."""
    try:
        totals = report["summary"]
        parsed = nonnegative(totals["parsed_events"])
        ignored = nonnegative(totals["ignored_lines"])
        rejected = nonnegative(totals["rejected_auth_lines"])
        alert_total = nonnegative(totals["alerts"])
        line_total = nonnegative(totals["total_lines"])
        alerts = report["alerts"]
        if (type(alerts) is not list or len(alerts) != alert_total or
                line_total != parsed + ignored + rejected or alert_total > parsed):
            raise CountsError
        counts = [0, 0]
        for alert in alerts:
            rule = alert["rule"]
            if type(rule) is not str or rule not in RULES:
                raise CountsError
            counts[RULES.index(rule)] += 1
        return {
            "schema": "ssh-triage-counts-v1",
            "coverage": "no_usable_input" if parsed == 0 else ("partial" if rejected else "usable"),
            "matches": "not_assessed" if parsed == 0 else ("present" if alert_total else "none_in_parsed"),
            "parsed_events": parsed,
            "ignored_lines": ignored,
            "rejected_auth_lines": rejected,
            "repeated_failure_alerts": counts[0],
            "success_after_failure_alerts": counts[1],
        }
    except (KeyError, TypeError, IndexError):
        raise CountsError from None


def write_new(path, payload):
    """Link a complete same-directory temporary file into a new name; never clobber.

    If the filesystem cannot make a hard link, decline rather than weaken this guarantee.
    The temporary file contains only already-projected counts.
    """
    try:
        _link_new(path, payload)
    except OSError:
        raise CountsError from None


def _link_new(path, payload):
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", prefix=".ssh-counts-", dir=path.parent,
                                         delete=False) as tmp:
            temp_name = tmp.name
            tmp.write(payload)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.link(temp_name, path)  # Atomic no-overwrite publication on supporting filesystems.
    finally:
        if temp_name is not None:
            os.unlink(temp_name)


def write_stream(fd, data):
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise OSError
        view = view[n:]


def main(argv=None):
    parser = PrivateParser(prog="share_counts.py", description=__doc__, allow_abbrev=False)
    parser.add_argument("log", type=Path, metavar="INPUT", help="UTF-8 text export to read locally")
    parser.add_argument("--output", type=Path, metavar="NEW_FILE", help="create a new JSON report; never overwrite")
    parser.add_argument("--year", type=int, help="explicit year for traditional syslog input")
    parser.add_argument("--utc-offset", help="fixed UTC offset for traditional syslog input")
    try:
        args = parser.parse_args(argv)
        from ssh_triage import analyze, parse_offset
        if args.year is not None and not 1 <= args.year <= 9999:
            raise CountsError
        offset = parse_offset(args.utc_offset) if args.utc_offset is not None else None
        with args.log.open(encoding="utf-8-sig") as source:
            summary = counts_only(analyze(source, year=args.year, offset=offset))
        raw = (json.dumps(summary, indent=2, ensure_ascii=True) + "\n").encode("ascii")
        if args.output is None:
            write_stream(1, raw)
        else:
            write_new(args.output, raw)
        return {"usable": 0, "partial": 2, "no_usable_input": 3}[summary["coverage"]]
    except Exception:
        # Do not copy exception text, parser diagnostics, paths or rejected source into errors.
        try:
            write_stream(2, b"Counts command did not complete. Check the input, options and destination locally.\n")
        except Exception:
            pass
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
