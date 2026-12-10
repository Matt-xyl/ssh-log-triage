"""Disk-backed, offline SSH triage; emit the reference JSON schema without building an event list."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory

from ssh_triage import iso, parse_line, parse_offset

EPOCH = datetime.min.replace(tzinfo=timezone.utc)
LINE_LIMIT = 65536   # decoded characters including the newline

SCHEMA = """
CREATE TABLE events(h TEXT, ip TEXT, u TEXT, t INTEGER, n INTEGER, failed INTEGER,
 PRIMARY KEY(h,ip,u,t,n)) WITHOUT ROWID;
CREATE TABLE rejects(n INTEGER PRIMARY KEY, reason TEXT);
CREATE TABLE alerts(t INTEGER, n INTEGER, h TEXT, ip TEXT, u TEXT,
 start_t INTEGER, start_n INTEGER, cnt INTEGER, success INTEGER, PRIMARY KEY(t,n)) WITHOUT ROWID;
"""


def stamp(dt):
    delta = dt - EPOCH
    return (delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds


def stamp_iso(value):
    return iso(EPOCH + timedelta(microseconds=value))


def scan_to_disk(db, source, year, offset):
    counts = dict(total_lines=0, parsed_events=0, ignored_lines=0, rejected_auth_lines=0,
                  failed_logins=0, accepted_logins=0, alerts=0)
    while True:
        line = source.readline(LINE_LIMIT + 1)
        if not line:
            break
        n = counts["total_lines"] + 1
        if len(line) > LINE_LIMIT:
            raise ValueError(f"line {n} exceeds the {LINE_LIMIT}-character limit")
        counts["total_lines"] = n
        event, error = parse_line(line, n, year, offset)
        if event:
            failed = event.result == "failed"
            db.execute("INSERT INTO events VALUES (?,?,?,?,?,?)",
                       (event.host,event.source_ip,event.user,stamp(event.timestamp),n,failed))
            counts["parsed_events"] += 1
            counts["failed_logins" if failed else "accepted_logins"] += 1
        elif error:
            counts["rejected_auth_lines"] += 1
            db.execute("INSERT INTO rejects VALUES (?,?)",(n,error))
        else:
            counts["ignored_lines"] += 1
    return counts


KEY = " WHERE h=? AND ip=? AND u=? "
ORDER = " ORDER BY t,n"


def detect(db, threshold, seconds):
    count = 0
    # Both cursors walk the same group's ordered table. The second cursor supplies
    # the oldest pending failure without a Python deque, even for a dense window.
    for key in db.execute("SELECT DISTINCT h,ip,u FROM events ORDER BY h,ip,u"):
        q = "SELECT t,n FROM events"+KEY+"AND failed=1"+ORDER
        failures = iter(db.execute(q,key))
        first = next(failures,None)
        size, alerted = 0, False
        for t,n,failed in db.execute("SELECT t,n,failed FROM events"+KEY+ORDER,key):
            while size and t - first[0] > seconds*1000000:
                size -= 1
                first = next(failures,None)
            if size < threshold:
                alerted = False
            if failed:
                size += 1
            if size >= threshold and (not failed or not alerted):
                db.execute("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?)",
                           (t,n,*key,first[0],first[1],size,not failed))
                count += 1
                alerted = True
            if not failed:
                while size:
                    first = next(failures,None)
                    size -= 1
                alerted = False
    return count


def dump(obj):
    return json.dumps(obj,separators=(",",":"),ensure_ascii=True,allow_nan=False)


def write_report(db, target, settings, summary):
    target.write('{"schema_version":1,"settings":'+dump(settings)+',"summary":'+dump(summary)+',"rejected_lines":[')
    for i,(n,reason) in enumerate(db.execute("SELECT n,reason FROM rejects ORDER BY n")):
        target.write(("," if i else "")+dump({"line":n,"reason":reason}))
    target.write('],"alerts":[')
    for i,(t,n,h,ip,u,st,sn,cnt,success) in enumerate(db.execute("SELECT * FROM alerts ORDER BY t,n")):
        head={"rule":"success_after_failures" if success else "repeated_failures",
              "priority":"high" if success else "medium","host":h,"source_ip":ip,"user":u,
              "first_seen":stamp_iso(st),"last_seen":stamp_iso(t),"failure_count":cnt}
        target.write(("," if i else "")+dump(head)[:-1]+',"evidence_lines":[')
        q="SELECT n FROM events"+KEY+"AND (t,n)>=(?,?) AND (t,n)<=(?,?)"+ORDER
        for j,(ln,) in enumerate(db.execute(q,(h,ip,u,st,sn,t,n))):
            target.write(("," if j else "")+str(ln))
        target.write("]}")
    target.write("]}\n")


def stream(source,target,*,threshold=5,window_seconds=300,year=None,offset=None,scratch=None):
    if type(threshold) is not int or threshold<2 or type(window_seconds) is not int or window_seconds<1:
        raise ValueError("threshold >=2 and positive window required")
    if year is not None and not 1<=year<=9999: raise ValueError("year must be between 1 and 9999")
    with TemporaryDirectory(prefix="ssh_triage_",dir=scratch) as tmp:
        path=Path(tmp)/"spool.db"
        db=sqlite3.connect(path)
        try:
            db.execute("PRAGMA journal_mode=OFF");db.execute("PRAGMA synchronous=OFF")
            db.execute("PRAGMA temp_store=FILE");db.execute("PRAGMA cache_size=-2048")
            db.executescript(SCHEMA)
            summary=scan_to_disk(db,source,year,offset)
            summary["alerts"]=detect(db,threshold,window_seconds)
            db.commit()
            settings={"threshold":threshold,"window_seconds":window_seconds,
                      "syslog_year":year,"syslog_utc_offset":str(offset) if offset else None}
            write_report(db,target,settings,summary)
            return summary,path.stat().st_size
        finally:
            db.close()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("log",type=Path);p.add_argument("--output",type=Path)
    p.add_argument("--scratch",type=Path,help="existing local directory with room for the temporary database")
    p.add_argument("--threshold",type=int,default=5);p.add_argument("--window",type=int,default=300)
    p.add_argument("--year",type=int);p.add_argument("--utc-offset")
    p.add_argument("--fail-on-alerts",action="store_true")
    args=p.parse_args()
    try:
        offset=parse_offset(args.utc_offset) if args.utc_offset else None
        with args.log.open(encoding="utf-8-sig") as source:
            if args.output:
                with args.output.open("x",encoding="utf-8",newline="\n") as out:
                    summary,db_bytes=stream(source,out,threshold=args.threshold,window_seconds=args.window,
                                            year=args.year,offset=offset,scratch=args.scratch)
            else:
                summary,db_bytes=stream(source,sys.stdout,threshold=args.threshold,window_seconds=args.window,
                                        year=args.year,offset=offset,scratch=args.scratch)
        print(f"SQLite primary spool: {db_bytes} bytes",file=sys.stderr)
        return 2 if summary["rejected_auth_lines"] else int(args.fail_on_alerts and summary["alerts"]>0)
    except (OSError,UnicodeError,ValueError,sqlite3.Error) as error:
        print(f"error: {ascii(str(error))}",file=sys.stderr);return 2
if __name__=="__main__":raise SystemExit(main())
