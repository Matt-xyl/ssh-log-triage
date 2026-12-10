import io,json,random,unittest
from datetime import datetime,timezone,timedelta
from pathlib import Path
from external_stream import stream,LINE_LIMIT
from ssh_triage import analyze,parse_offset

class StreamTests(unittest.TestCase):
    def check(self,lines,**kw):
        text="\n".join(lines)+"\n"
        out=io.StringIO()
        summary,size=stream(io.StringIO(text),out,**kw)
        ref=analyze(io.StringIO(text),**kw)
        self.assertEqual(json.loads(out.getvalue()),ref)
        self.assertGreater(size,0)
        return ref
    def test_fixtures_and_classic_year_constraints(self):
        root=Path(__file__).resolve().parents[1]
        for fname,kw in (("auth.log",{}),("traditional.log",{}),
                         ("traditional.log",dict(year=2026,offset=parse_offset("+08:00")))):
            self.check((root/"examples"/fname).read_text().splitlines(),**kw)
        rows=["Dec 31 23:59:59 h sshd[1]: Failed password for u from 192.0.2.1 port 41",
              "Jan  1 00:00:01 h sshd[1]: Failed password for u from 192.0.2.1 port 41"]
        self.assertEqual(self.check(rows,year=2026,offset=parse_offset("+00:00"),threshold=2)["alerts"],[])
    def test_microsecond_cutoff_and_equal_time_order(self):
        def row(t,result):return f"2026-01-01T00:00:{t}Z one sshd[1]: {result} password for u from 192.0.2.1 port 1"
        for t,count in (("01.000000",2),("01.000001",0)):
            ref=self.check([row(t,"Failed"),row("00.000000","Failed"),row(t,"Accepted")],threshold=2,window_seconds=1)
            self.assertEqual(len(ref["alerts"]),count)
    def test_random_groups_out_of_order_and_resets(self):
        r=random.Random(431)
        for test in range(16):
            base=datetime(2026,1,1,tzinfo=timezone.utc)
            rows=[]
            for i in range(110):
                t=base+timedelta(seconds=r.randrange(26))
                rows.append(f"{t.isoformat()} h{r.randrange(2)} sshd[2]: {r.choice(['Failed','Failed','Accepted'])} password for u{r.randrange(2)} from 192.0.2.1 port 123")
            rows.extend(["ignored","bad h sshd[2]: Failed odd"])
            self.check(rows,threshold=2+(test%4),window_seconds=3+(test%3))
    def test_dense_single_window_keeps_all_source_lines(self):
        f="2026-01-01T00:00:00Z h sshd[2]: Failed password for u from 192.0.2.12 port 123"
        res=self.check([f]*1200+[f.replace("Failed","Accepted")],threshold=2)
        self.assertEqual(len(res["alerts"][-1]["evidence_lines"]),1201)
    def test_oversized_line_declined(self):
        with self.assertRaisesRegex(ValueError,"line 1 exceeds"):stream(io.StringIO("a"*(LINE_LIMIT+1)),io.StringIO())
