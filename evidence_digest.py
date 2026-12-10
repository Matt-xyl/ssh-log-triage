"""Write a minimal evidence index for a simulated SSH log, without copying identities or timestamps."""
import argparse
import json
from pathlib import Path

from ssh_triage import analyze, parse_offset


def digest(report):
    return {
        "kind": "identity-minimized evidence index",
        "parsed": report["summary"]["parsed_events"],
        "ignored": report["summary"]["ignored_lines"],
        "rejected": report["summary"]["rejected_auth_lines"],
        "alerts": [
            {"id": seq, "rule": a["rule"], "failures": a["failure_count"],
             "lines": list(a["evidence_lines"])}
            for seq, a in enumerate(report["alerts"], 1)
        ],
        "interpretation": "Matching sequences are review leads, not proof of compromise.",
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("log", type=Path)
    p.add_argument("--year", type=int)
    p.add_argument("--utc-offset")
    args = p.parse_args()
    try:
        offset = parse_offset(args.utc_offset) if args.utc_offset else None
        with args.log.open(encoding="utf-8-sig") as source:
            report = analyze(source, year=args.year, offset=offset)
        print(json.dumps(digest(report), indent=2, ensure_ascii=True))
        return 2 if report["summary"]["rejected_auth_lines"] else 0
    except (OSError, UnicodeError, ValueError) as e:
        p.exit(2, f"error: {ascii(str(e))}\n")


if __name__ == "__main__":
    raise SystemExit(main())
