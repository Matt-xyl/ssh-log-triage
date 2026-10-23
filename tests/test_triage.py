import contextlib
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest

from ssh_triage import analyze, main, parse_line, parse_offset, text_report


def entry(second, result="Failed", user="admin", ip="203.0.113.20", host="lab", method="password"):
    stamp = datetime.fromtimestamp(1790841600 + second, timezone.utc).isoformat()
    return f"{stamp} {host} sshd[42]: {result} {method} for {user} from {ip} port 45000 ssh2"


class DetectionTests(unittest.TestCase):
    def test_threshold_and_success_evidence(self):
        report = analyze([entry(t) for t in range(5)] + [entry(5, "Accepted")])
        self.assertEqual([a["rule"] for a in report["alerts"]],
                         ["repeated_failures", "success_after_failures"])
        self.assertEqual(report["alerts"][1]["evidence_lines"], [1, 2, 3, 4, 5, 6])
        self.assertEqual(report["summary"]["accepted_logins"], 1)

    def test_below_threshold(self):
        self.assertEqual(analyze([entry(i) for i in range(4)])["alerts"], [])

    def test_inclusive_window_boundary(self):
        self.assertEqual(len(analyze([entry(0), entry(300)], threshold=2)["alerts"]), 1)

    def test_outside_window(self):
        self.assertEqual(analyze([entry(0), entry(301)], threshold=2)["alerts"], [])

    def test_distinct_host_user_and_ip_do_not_mix(self):
        for changes in ({"host": "other"}, {"user": "other"}, {"ip": "192.0.2.1"}):
            with self.subTest(changes=changes):
                report = analyze([entry(0), entry(1, **changes)], threshold=2)
                self.assertEqual(report["alerts"], [])

    def test_out_of_order_keeps_original_line_numbers(self):
        report = analyze([entry(3, "Accepted"), entry(2), entry(1)], threshold=2)
        self.assertEqual(report["alerts"][1]["evidence_lines"], [3, 2, 1])

    def test_duplicate_burst_alerts_suppressed_and_later_burst_rearms(self):
        report = analyze([entry(i) for i in [0, 1, 2, 400, 401]], threshold=2)
        self.assertEqual(len(report["alerts"]), 2)

    def test_success_resets_account_history(self):
        lines = [entry(0), entry(1, "Accepted"), entry(2), entry(3, "Accepted")]
        self.assertEqual(analyze(lines, threshold=2)["alerts"], [])

    def test_success_does_not_reuse_failures(self):
        report = analyze([entry(0), entry(1), entry(2, "Accepted"), entry(3, "Accepted")], threshold=2)
        self.assertEqual(len(report["alerts"]), 2)

    def test_ipv6_canonicalization(self):
        report = analyze([entry(0, ip="2001:db8::1"), entry(1, ip="2001:0db8:0:0:0:0:0:1")], threshold=2)
        self.assertEqual(report["alerts"][0]["source_ip"], "2001:db8::1")

    def test_utc_conversion(self):
        line = "2026-10-01T08:00:00+08:00 lab sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2"
        event, error = parse_line(line, 1)
        self.assertIsNone(error)
        self.assertEqual(event.timestamp.hour, 0)

    def test_traditional_requires_explicit_context(self):
        line = "Oct  1 08:00:00 lab sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2"
        self.assertEqual(parse_line(line, 1)[1], "invalid_or_ambiguous_timestamp")
        event, error = parse_line(line, 1, 2026, parse_offset("+08:00"))
        self.assertIsNone(error)
        self.assertEqual(event.timestamp.hour, 0)

    def test_invalid_address_port_and_timestamp_rejected(self):
        lines = [entry(0, ip="999.1.2.3"), entry(0).replace("45000", "70000"),
                 entry(0).replace("+00:00", ""), entry(0).replace("2026-10-01", "2026-02-30")]
        report = analyze(lines)
        self.assertEqual(report["summary"]["rejected_auth_lines"], 4)
        self.assertEqual(report["summary"]["parsed_events"], 0)

    def test_invalid_user_publickey_and_session_process(self):
        line = entry(0, user="invalid user admin", method="publickey").replace("sshd[", "sshd-session[")
        event, error = parse_line(line, 1)
        self.assertIsNone(error)
        self.assertEqual(event.user, "admin")

    def test_noise_empty_and_unsupported_accounting(self):
        report = analyze(["", "unrelated log", entry(0, method="keyboard-interactive")])
        self.assertEqual(report["summary"]["ignored_lines"], 2)
        self.assertEqual(report["summary"]["rejected_auth_lines"], 1)
        self.assertEqual(analyze([])["summary"]["total_lines"], 0)

    def test_terminal_control_characters_do_not_reach_output(self):
        report = analyze([entry(0, user="admin\x1b[31m"), entry(1, user="admin\x1b[31m")], threshold=2)
        self.assertEqual(report["summary"]["rejected_auth_lines"], 2)
        self.assertNotIn("\x1b", text_report(report))

    def test_invalid_settings_and_offsets(self):
        for kwargs in ({"threshold": 1}, {"window_seconds": 0}):
            with self.assertRaises(ValueError):
                analyze([], **kwargs)
        for offset in ("08:00", "+24:00", "+08:60"):
            with self.assertRaises(ValueError):
                parse_offset(offset)
        self.assertEqual(parse_offset("-05:30").utcoffset(None).total_seconds(), -19800)


class CLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.log = Path(self.temp.name) / "input.log"
        self.log.write_text("\n".join(entry(i) for i in range(5)), encoding="utf-8")

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_json_and_alert_exit_code(self):
        code, out, _ = self.run_cli(str(self.log), "--format", "json", "--fail-on-alerts")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["summary"]["alerts"], 1)

    def test_existing_output_and_input_are_preserved(self):
        before = self.log.read_bytes()
        code, _, _ = self.run_cli(str(self.log), "--output", str(self.log))
        self.assertEqual(code, 2)
        self.assertEqual(self.log.read_bytes(), before)

    def test_new_output_and_default_success(self):
        target = Path(self.temp.name) / "report.json"
        code, out, _ = self.run_cli(str(self.log), "--output", str(target), "--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        self.assertEqual(json.loads(target.read_text())["schema_version"], 1)

    def test_rejected_authentication_is_incomplete_exit(self):
        self.log.write_text(entry(0, ip="invalid"), encoding="utf-8")
        code, out, _ = self.run_cli(str(self.log), "--format", "json")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["summary"]["rejected_auth_lines"], 1)

    def test_missing_file_and_bad_encoding(self):
        self.assertEqual(self.run_cli(str(self.log) + ".missing")[0], 2)
        self.log.write_bytes(b"\xff\xfe")
        self.assertEqual(self.run_cli(str(self.log))[0], 2)

    def test_documented_example(self):
        example = Path(__file__).resolve().parents[1] / "examples" / "auth.log"
        code, out, _ = self.run_cli(str(example), "--format", "json")
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["summary"], {"total_lines": 10, "parsed_events": 9,
                         "ignored_lines": 1, "rejected_auth_lines": 0,
                         "failed_logins": 7, "accepted_logins": 2, "alerts": 2})


if __name__ == "__main__":
    unittest.main()
