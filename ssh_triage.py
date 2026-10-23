"""Offline SSH authentication-log triage. Python 3.11+, standard library only."""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import re
import sys


HEADER = re.compile(
    r"^(?P<stamp>.+?)\s+(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s+(?P<message>.*)$"
)
AUTH = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>password|publickey) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
    r"(?: ssh2(?:[: ].*)?)?$"
)
CLASSIC = re.compile(r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})$")
MONTHS = {name: i for i, name in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1
)}


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    host: str
    user: str
    source_ip: str
    result: str
    method: str
    line: int


def parse_offset(value: str) -> timezone:
    if not re.fullmatch(r"[+-]\d{2}:\d{2}", value):
        raise ValueError("UTC offset must look like +08:00 or +00:00")
    hours, minutes = map(int, value[1:].split(":"))
    if hours > 23 or minutes > 59:
        raise ValueError("UTC offset is outside the valid range")
    delta = timedelta(hours=hours, minutes=minutes)
    return timezone(delta if value[0] == "+" else -delta)


def parse_timestamp(value: str, year: int | None, offset: timezone | None) -> datetime:
    classic = CLASSIC.fullmatch(value)
    if classic:
        if year is None or offset is None:
            raise ValueError("traditional syslog requires both --year and --utc-offset")
        month, day, clock = classic.groups()
        hour, minute, second = map(int, clock.split(":"))
        stamp = datetime(year, MONTHS[month], int(day), hour, minute, second, tzinfo=offset)
    else:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            raise ValueError("ISO timestamps must include Z or a UTC offset")
    return stamp.astimezone(timezone.utc)


def parse_line(line: str, number: int, year: int | None = None,
               offset: timezone | None = None) -> tuple[Event | None, str | None]:
    header = HEADER.fullmatch(line.strip())
    if header is None:
        return None, None
    message = header["message"]
    if not message.startswith(("Failed ", "Accepted ")):
        return None, None
    auth = AUTH.fullmatch(message)
    if auth is None:
        return None, "unsupported_auth_message"
    try:
        stamp = parse_timestamp(header["stamp"], year, offset)
    except (ValueError, OverflowError):
        return None, "invalid_or_ambiguous_timestamp"
    try:
        address = str(ipaddress.ip_address(auth["ip"]))
        if not 1 <= int(auth["port"]) <= 65535:
            raise ValueError("invalid source port")
    except ValueError:
        return None, "invalid_source_address_or_port"
    if any(ord(c) < 32 or ord(c) == 127 for c in header["host"] + auth["user"]):
        return None, "invalid_identity"
    return Event(stamp, header["host"], auth["user"], address,
                 auth["result"].lower(), auth["method"], number), None


def iso(stamp: datetime) -> str:
    return stamp.isoformat().replace("+00:00", "Z")


def analyze(lines, *, threshold: int = 5, window_seconds: int = 300,
            year: int | None = None, offset: timezone | None = None) -> dict:
    if threshold < 2 or window_seconds < 1:
        raise ValueError("threshold must be at least 2; window must be positive")
    events = []
    rejected = []
    ignored = 0
    total = 0
    for total, line in enumerate(lines, 1):
        event, error = parse_line(line, total, year, offset)
        if event:
            events.append(event)
        elif error:
            rejected.append({"line": total, "reason": error})
        else:
            ignored += 1
    events.sort(key=lambda e: (e.timestamp, e.line))
    pending = defaultdict(deque)
    alerted = set()
    alerts = []
    window = timedelta(seconds=window_seconds)
    for event in events:
        key = (event.host, event.source_ip, event.user)
        failures = pending[key]
        while failures and event.timestamp - failures[0].timestamp > window:
            failures.popleft()
        if len(failures) < threshold:
            alerted.discard(key)
        if event.result == "failed":
            failures.append(event)
            rule = "repeated_failures"
            if len(failures) < threshold or key in alerted:
                continue
            alerted.add(key)
            evidence = list(failures)
        else:
            if len(failures) < threshold:
                failures.clear()
                alerted.discard(key)
                continue
            rule = "success_after_failures"
            evidence = [*failures, event]
        alerts.append({
            "rule": rule,
            "priority": "high" if rule == "success_after_failures" else "medium",
            "host": event.host, "source_ip": event.source_ip, "user": event.user,
            "first_seen": iso(evidence[0].timestamp), "last_seen": iso(event.timestamp),
            "failure_count": len(failures), "evidence_lines": [e.line for e in evidence],
        })
        if event.result == "accepted":
            failures.clear()
            alerted.discard(key)
    return {
        "schema_version": 1,
        "settings": {"threshold": threshold, "window_seconds": window_seconds,
                     "syslog_year": year, "syslog_utc_offset": str(offset) if offset else None},
        "summary": {"total_lines": total, "parsed_events": len(events),
                    "ignored_lines": ignored, "rejected_auth_lines": len(rejected),
                    "failed_logins": sum(e.result == "failed" for e in events),
                    "accepted_logins": sum(e.result == "accepted" for e in events),
                    "alerts": len(alerts)},
        "rejected_lines": rejected, "alerts": alerts,
    }


def text_report(report: dict) -> str:
    summary = report["summary"]
    rows = ["SSH log triage", f"Events: {summary['parsed_events']} | Alerts: {summary['alerts']}",
            f"Ignored lines: {summary['ignored_lines']} | Rejected authentication lines: {summary['rejected_auth_lines']}"]
    for alert in report["alerts"]:
        # JSON quoting keeps log-controlled identity strings safe for terminal output.
        identity = " ".join(f"{field}={json.dumps(alert[field], ensure_ascii=True)}"
                            for field in ("host", "source_ip", "user"))
        rows.extend([f"[{alert['priority'].upper()}] {alert['rule']} {identity}",
                     f"  {alert['first_seen']} to {alert['last_seen']}; failures={alert['failure_count']}",
                     "  evidence lines: " + ", ".join(map(str, alert["evidence_lines"]))])
    if report["rejected_lines"]:
        rows.append("Some authentication lines were rejected. Inspect JSON rejected_lines and timestamp options.")
    rows.append("Alerts need investigation; a matching pattern does not prove a compromise.")
    return "\n".join(rows) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, help="UTF-8 log to read locally")
    parser.add_argument("--threshold", type=int, default=5, help="failures needed (default: 5)")
    parser.add_argument("--window", type=int, default=300, help="inclusive window in seconds (default: 300)")
    parser.add_argument("--year", type=int, help="explicit year for traditional syslog")
    parser.add_argument("--utc-offset", help="traditional syslog offset, e.g. +08:00; use = for negative offsets")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", type=Path, help="create a new report file; existing files are refused")
    parser.add_argument("--fail-on-alerts", action="store_true", help="exit 1 if alerts exist")
    args = parser.parse_args(argv)
    try:
        offset = parse_offset(args.utc_offset) if args.utc_offset else None
        if args.year is not None and not 1 <= args.year <= 9999:
            raise ValueError("year must be between 1 and 9999")
        with args.log.open(encoding="utf-8-sig") as source:
            report = analyze(source, threshold=args.threshold, window_seconds=args.window,
                             year=args.year, offset=offset)
        rendered = (json.dumps(report, indent=2, ensure_ascii=True) + "\n"
                    if args.format == "json" else text_report(report))
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n") as target:
                target.write(rendered)
        else:
            sys.stdout.write(rendered)
        # Incomplete parsing must not be mistaken for a clean scan.
        if report["summary"]["rejected_auth_lines"]:
            return 2
        return 1 if args.fail_on_alerts and report["alerts"] else 0
    except (OSError, UnicodeError, ValueError) as error:
        print(f"error: {ascii(str(error))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
