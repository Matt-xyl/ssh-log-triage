import unittest
from html.parser import HTMLParser
from pathlib import Path
from ssh_triage import analyze
from timeline import html_report,text_report,public_rows

class Doc(HTMLParser):
    def __init__(self):
        super().__init__();self.tags=[];self.attrs=[];self.text=[]
    def handle_starttag(self,tag,attrs):self.tags.append(tag);self.attrs+=attrs
    def handle_data(self,data):self.text.append(data)

class TimelineTests(unittest.TestCase):
    def test_fixture_evidence_reference_and_elapsed_time(self):
        with (Path(__file__).resolve().parents[1]/"examples"/"auth.log").open() as f:r=analyze(f)
        html=html_report(r); txt=text_report(r)
        for body in (html,txt):
            for raw in ("lab-server","203.0.113.20","admin","2026-10-01T"):self.assertNotIn(raw,body)
            for val in ("2, 3, 4, 5, 6, 7","+00:02:10","Account 1","Source 1"):self.assertIn(val,body)
        d=Doc();d.feed(html);self.assertEqual(d.tags.count("summary"),2)
        self.assertIn(("href","#chronology"),d.attrs);self.assertIn(("tabindex","-1"),d.attrs)
    def test_malicious_looking_identities_are_never_embedded(self):
        lines=['2026-01-01T00:00:00Z <img/onerror=oops> sshd[1]: Failed password for <script>x</script> from 192.0.2.1 port 12']*2
        r=analyze(lines,threshold=2);self.assertEqual(len(r["alerts"]),1)
        html=html_report(r);d=Doc();d.feed(html)
        self.assertNotIn("script",d.tags);self.assertNotIn("img",d.tags)
        self.assertNotIn("oops",html);self.assertNotIn("192.0.2.1",html)
        self.assertFalse(any(k.startswith("on") or (k in ("href","src") and not v.startswith("#")) for k,v in d.attrs))
    def test_separate_group_alias_namespaces(self):
        rows=[]
        for user,host in (("one","host"),("two","host"),("one","newhost")):
            rows+= [f"2026-01-01T00:00:00Z {host} sshd[1]: Failed password for {user} from 192.0.2.9 port 8"]*2
        r=public_rows(analyze(rows,threshold=2))
        self.assertEqual([a[2] for a in r],[("Host 1","Source 1","Account 1"),("Host 1","Source 1","Account 2"),("Host 2","Source 1","Account 1")])
    def test_empty_has_coverage(self):
        r=analyze(["ordinary", "bad h sshd[4]: Failed unsupported"])
        self.assertIn("Rejected authentication lines: 1",html_report(r));self.assertIn("No matching",text_report(r))
