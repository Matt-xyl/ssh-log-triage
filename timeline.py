"""Make a static, identity-minimized HTML or plain-text alert timeline from local simulated SSH evidence."""
import argparse
from datetime import datetime,timedelta
from html import escape
from pathlib import Path
import sys

from ssh_triage import analyze,parse_offset

RULES={"repeated_failures":"Failure threshold reached",
       "success_after_failures":"Accepted login after failures"}

def elapsed(delta):
    seconds=delta.days*86400+delta.seconds
    hours,rest=divmod(seconds,3600);minutes,sec=divmod(rest,60)
    frac=f".{delta.microseconds:06d}".rstrip("0") if delta.microseconds else ""
    return f"+{hours:02d}:{minutes:02d}:{sec:02d}{frac}"


def public_rows(report):
    maps={k:{} for k in ("host","source_ip","user")}
    label={"host":"Host","source_ip":"Source","user":"Account"}
    def alias(k,value):
        pool=maps[k]
        if value not in pool:pool[value]=f"{label[k]} {len(pool)+1}"
        return pool[value]
    if not report["alerts"]:return []
    read=lambda s:datetime.fromisoformat(s.replace("Z","+00:00"))
    start=min(read(a["first_seen"]) for a in report["alerts"])
    rows=[]
    for i,a in enumerate(report["alerts"],1):
        if a["rule"] not in RULES:raise ValueError("unrecognized rule")
        ns=a["evidence_lines"]
        if not ns or any(type(n) is not int or n<=0 for n in ns):raise ValueError("invalid evidence lines")
        rows.append((i,RULES[a["rule"]],tuple(alias(k,a[k]) for k in maps),
                     elapsed(read(a["first_seen"])-start),elapsed(read(a["last_seen"])-start),
                     ", ".join(str(n) for n in ns)))
    return rows

def overview(report):
    s=report["summary"]
    return (f"{s['alerts']} alerts from {s['parsed_events']} parsed events. "
            f"Ignored lines: {s['ignored_lines']}. Rejected authentication lines: {s['rejected_auth_lines']}.")

LIMIT="Sequences are leads, not proof of compromise. Groups, relative times and evidence line numbers can still identify activity to someone who has the source."
CLOCK="Elapsed time starts at the earliest evidence used by any alert, not at the beginning of the file."
CSS="""
:root{color-scheme:light;font:16px/1.5 system-ui,sans-serif;color:#182a33;background:#fff}
body{max-width:51rem;margin:0 auto;padding:1rem clamp(1rem,4vw,3rem) 3rem}h1{font:600 clamp(1.8rem,6vw,3rem)/1.1 Georgia,serif;margin:1.4rem 0 .6rem}
h2{font-size:1.25rem}p{max-width:66ch}.note{color:#40545c}a{color:#075777}
ol{padding:0;list-style:none}li{border-top:1px solid #9aabb1;padding:1rem 0}li h3{margin:.15rem 0;font-size:1.05rem}
li p{margin:.25rem 0}summary{cursor:pointer;color:#075777}details p{overflow-wrap:anywhere}
:focus-visible{outline:3px solid #0b63a3;outline-offset:2px}time,.lines{font-variant-numeric:tabular-nums}
@media print{details::details-content{display:block}}"""

def html_report(report):
    rows=public_rows(report)
    intro=("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
           "<meta name='viewport' content='width=device-width,initial-scale=1'>"
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
           "<title>SSH evidence timeline</title><style>"+CSS+"</style></head><body>"
           "<main><h1>SSH evidence timeline</h1><p>"+escape(overview(report))+"</p>"
           "<p><a href='#chronology'>Jump to the chronology</a></p><p class='note'>"
           "Names and addresses are replaced with report-local aliases; absolute timestamps are omitted. "
           +escape(CLOCK)+"</p><h2 tabindex='-1' id='chronology'>Chronology</h2>")
    cards=[]
    for idx,rule,names,lo,hi,lines in rows:
        cards.append(f"<li><h3>{idx}. {escape(rule)}</h3><p>{escape(' · '.join(names))}</p>"
                     f"<p>Evidence interval: {escape(lo)} to {escape(hi)}</p>"
                     f"<details><summary>Source lines for alert {idx}</summary><p class='lines'>{escape(lines)}</p></details></li>")
    content="<ol>"+"".join(cards)+"</ol>" if rows else "<p>No matching alert sequence in the parsed events.</p>"
    return intro+content+"<h2>Interpretation</h2><p>"+escape(LIMIT)+"</p></main></body></html>\n"

def text_report(report):
    lines=["SSH evidence timeline",overview(report),CLOCK]
    for i,rule,names,a,b,ns in public_rows(report):
        lines.extend((f"{i}. {rule}: {a} to {b}"," / ".join(names),f"Source lines: {ns}"))
    if not report["alerts"]:lines.append("No matching alert sequence in the parsed events.")
    lines.append(LIMIT)
    return "\n".join(lines)+"\n"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("log",type=Path);p.add_argument("--output",type=Path,required=True)
    p.add_argument("--format",choices=("html","text"),default="html")
    p.add_argument("--threshold",type=int,default=5);p.add_argument("--window",type=int,default=300)
    p.add_argument("--year",type=int);p.add_argument("--utc-offset")
    a=p.parse_args()
    try:
        if a.year is not None and not 1<=a.year<=9999: raise ValueError("year must be between 1 and 9999")
        offset=parse_offset(a.utc_offset) if a.utc_offset else None
        with a.log.open(encoding="utf-8-sig") as src:
            r=analyze(src,threshold=a.threshold,window_seconds=a.window,year=a.year,offset=offset)
        out=(html_report if a.format=="html" else text_report)(r)
        with a.output.open("x",encoding="utf8",newline="\n") as dst:dst.write(out)
        return 2 if r["summary"]["rejected_auth_lines"] else 0
    except (OSError,UnicodeError,ValueError) as e:
        print(f"error: {ascii(str(e))}",file=sys.stderr);return 2
if __name__=="__main__":raise SystemExit(main())
