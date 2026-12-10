import json
from pathlib import Path
import unittest
from evidence_digest import digest
from ssh_triage import analyze

class DigestTests(unittest.TestCase):
    def test_traceable_without_raw_identities(self):
        path = Path(__file__).resolve().parents[1]/"examples"/"auth.log"
        with path.open(encoding="utf8") as f:
            full = analyze(f)
        out = digest(full)
        self.assertEqual([a["lines"] for a in out["alerts"]], [[2,3,4,5,6],[2,3,4,5,6,7]])
        text = json.dumps(out)
        for a in full["alerts"]:
            for k in ("host","source_ip","user","first_seen","last_seen"):
                self.assertNotIn(a[k], text)
    def test_rejected_and_ignored_visible(self):
        r = digest(analyze(["nothing", "bad h sshd[1]: Failed nonsense"]))
        self.assertEqual((r["parsed"],r["ignored"],r["rejected"],r["alerts"]),(0,1,1,[]))
