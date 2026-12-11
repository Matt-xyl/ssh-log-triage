"""Public synthetic fixture only. No live accounts, daemons or network requests."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import share_counts as s

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "auth.log"
OLD_DATE = b"2026-10-01"
TOKEN = "PRIVATE-CANARY-Z7"
SAFE_ERROR = b"Counts command did not complete. Check the input, options and destination locally.\n"
KEYS = {"schema", "coverage", "matches", "parsed_events", "ignored_lines", "rejected_auth_lines",
        "repeated_failure_alerts", "success_after_failure_alerts"}


class Counts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.src = self.base / (TOKEN + "-input.log")
        self.target = self.base / (TOKEN + "-destination.json")

    def cli(self, *args):
        return subprocess.run([sys.executable, "-B", str(ROOT / "share_counts.py"), *map(str, args)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)

    def read(self, result, status):
        self.assertEqual(result.returncode, status)
        self.assertEqual(result.stderr, b"")
        text = result.stdout
        for forbidden in (TOKEN.encode(), OLD_DATE, b"203.0.113.", b"lab-server", b"admin",
                          b"source_ip", b"evidence_lines", b"first_seen", b"last_seen", b"sshd["):
            self.assertNotIn(forbidden, text)
        fields = json.loads(text)
        self.assertEqual(set(fields), KEYS)
        self.assertEqual(fields["schema"], "ssh-triage-counts-v1")
        self.assertIn(fields["coverage"], ("usable", "partial", "no_usable_input"))
        self.assertIn(fields["matches"], ("present", "none_in_parsed", "not_assessed"))
        for key in KEYS - {"schema", "coverage", "matches"}:
            self.assertIs(type(fields[key]), int)
            self.assertGreaterEqual(fields[key], 0)
        return fields

    def safe_failure(self, result):
        self.assertEqual((result.returncode, result.stdout, result.stderr), (4, b"", SAFE_ERROR))

    def lines(self):
        return SAMPLE.read_text(encoding="utf-8").splitlines()

    def test_allowed_default_fixture_fields_and_exact_release_asset(self):
        result = self.cli(SAMPLE)
        fields = self.read(result, 0)
        self.assertEqual(fields, {"schema":"ssh-triage-counts-v1", "coverage":"usable", "matches":"present",
                                  "parsed_events":9, "ignored_lines":1, "rejected_auth_lines":0,
                                  "repeated_failure_alerts":1, "success_after_failure_alerts":1})
        self.assertEqual(result.stdout, (ROOT / "examples" / "counts-only.json").read_bytes())

    def test_replacing_synthetic_identifiers_changes_no_output_bytes(self):
        original = SAMPLE.read_text(encoding="utf-8")
        renamed = original.replace("admin", TOKEN+"-user").replace("lab-server", TOKEN+"-host").replace("203.0.113.20", "192.0.2.38")
        self.assertNotEqual(renamed, original)
        self.src.write_text(renamed, encoding="utf-8")
        result = self.cli(self.src)
        self.read(result, 0)
        self.assertEqual(result.stdout, self.cli(SAMPLE).stdout)

    def test_single_usable_record_means_no_matches_not_unusable(self):
        self.src.write_text(self.lines()[1]+"\n", encoding="utf-8")
        fields = self.read(self.cli(self.src), 0)
        self.assertEqual((fields["coverage"], fields["matches"], fields["parsed_events"]), ("usable", "none_in_parsed", 1))

    def test_empty_and_ignored_only(self):
        for text, ignored in (("",0), (TOKEN + " ordinary note\n",1)):
            with self.subTest(text=text):
                self.src.write_text(text, encoding="utf-8")
                fields = self.read(self.cli(self.src), 3)
                self.assertEqual((fields["matches"],fields["coverage"],fields["ignored_lines"]), ("not_assessed","no_usable_input",ignored))

    def malformed(self):
        line = self.lines()[1]
        return line.split(": Failed", 1)[0] + ": Failed " + TOKEN + " malformed synthetic record\n"

    def test_rejected_only_not_assessed(self):
        self.src.write_text(self.malformed(), encoding="utf-8")
        f = self.read(self.cli(self.src), 3)
        self.assertEqual((f["rejected_auth_lines"], f["matches"]), (1, "not_assessed"))

    def test_partial_input_with_and_without_known_matches(self):
        for valid, matches in [(self.lines()[1], "none_in_parsed"), (SAMPLE.read_text(encoding="utf-8"),"present")]:
            with self.subTest(matches=matches):
                self.src.write_text(valid.rstrip("\n")+"\n"+self.malformed(), encoding="utf-8")
                f = self.read(self.cli(self.src), 2)
                self.assertEqual((f["coverage"], f["matches"], f["rejected_auth_lines"]), ("partial", matches, 1))

    def test_traditional_syslog_is_unassessed_without_timestamp_options(self):
        file = ROOT / "examples" / "traditional.log"
        self.assertEqual(self.read(self.cli(file), 3)["coverage"], "no_usable_input")
        self.assertEqual(self.read(self.cli(file,"--year","2026","--utc-offset","+00:00"), 0)["coverage"], "usable")

    def test_bad_argv_input_names_never_echoed(self):
        cases = [(self.src,), (self.src, "--made-up-"+TOKEN), (SAMPLE,"--year",TOKEN),
                 (SAMPLE,"--year","0"), (SAMPLE,"--utc-offset",TOKEN), (SAMPLE,"--output"),
                 (SAMPLE,"--out",self.target)]
        for args in cases:
            with self.subTest(args=args):
                self.safe_failure(self.cli(*args))

    def test_decode_error_prints_no_bytes_paths_or_partial_report(self):
        self.src.write_bytes((TOKEN+" ").encode() + b"\xff")
        self.safe_failure(self.cli(self.src, "--output", self.target))
        self.assertFalse(self.target.exists())

    def test_output_new_only_and_source_protected(self):
        result = self.cli(SAMPLE, "--output", self.target)
        self.assertEqual((result.returncode,result.stdout,result.stderr),(0,b"",b""))
        self.assertEqual(self.target.read_bytes(), self.cli(SAMPLE).stdout)
        self.target.write_bytes(TOKEN.encode())
        self.safe_failure(self.cli(SAMPLE,"--output",self.target))
        self.assertEqual(self.target.read_text(), TOKEN)
        self.src.write_bytes(SAMPLE.read_bytes())
        self.safe_failure(self.cli(self.src,"--output",self.src))
        self.assertEqual(self.src.read_bytes(), SAMPLE.read_bytes())
        self.assertEqual(list(self.base.glob(".ssh-counts-*")), [])

    def test_unavailable_export_destination_never_echoed(self):
        self.safe_failure(self.cli(SAMPLE,"--output",self.base / TOKEN / "missing" / TOKEN))
        self.assertFalse(self.target.exists())

    def test_partial_run_writes_qualified_report_even_with_nonzero_exit(self):
        self.src.write_text(self.lines()[1]+"\n"+self.malformed(), encoding="utf-8")
        r = self.cli(self.src,"--output",self.target)
        self.assertEqual((r.returncode,r.stdout,r.stderr),(2,b"",b""))
        self.assertEqual(json.loads(self.target.read_bytes())["coverage"], "partial")

    def row(self):
        return {"summary": {"parsed_events":1,"ignored_lines":0,"rejected_auth_lines":0,"alerts":1,"total_lines":1,
                            "unrecognized_future_field":TOKEN}, "alerts":[{"rule":"repeated_failures","other":TOKEN}],
                "future_container":[TOKEN]}

    def test_unknown_fields_cannot_change_output_schema(self):
        result = s.counts_only(self.row())
        self.assertEqual(set(result), KEYS)
        self.assertNotIn(TOKEN, json.dumps(result))

    def test_unknown_rule_bad_numeric_type_or_inconsistent_counts_refused(self):
        for change in ("rule","bool","string","negative","total","alerts","missing"):
            with self.subTest(change=change):
                r=self.row()
                if change=="rule": r["alerts"][0]["rule"]=TOKEN
                elif change=="bool": r["summary"]["ignored_lines"]=True
                elif change=="string": r["summary"]["parsed_events"]=TOKEN
                elif change=="negative": r["summary"]["parsed_events"]=-1
                elif change=="total": r["summary"]["total_lines"]=2
                elif change=="alerts": r["summary"]["alerts"]=0
                else: del r["summary"]["ignored_lines"]
                with self.assertRaises(s.CountsError): s.counts_only(r)

    def test_unavailable_hard_link_refuses_without_partial_destination(self):
        # Exercise filesystem-specific error path without changing permissions on another folder.
        with patch.object(os, "link", side_effect=OSError(TOKEN)):
            with self.assertRaises(s.CountsError) as caught:
                s.write_new(self.target, b'{"schema":"example"}\n')
        self.assertEqual(str(caught.exception), "")
        self.assertFalse(self.target.exists())
        self.assertEqual(list(self.base.glob(".ssh-counts-*")), [])
