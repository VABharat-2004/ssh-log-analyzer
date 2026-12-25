import unittest
from datetime import datetime, timedelta
from pathlib import Path

from analyzer import Login, analyze, parse_log

START = datetime(2026, 1, 1, 12, 0)
SAMPLE = Path(__file__).with_name("sample_auth.log")


def attempt(minute, success=False, user="root", ip="203.0.113.5"):
    return Login(START + timedelta(minutes=minute), user, ip, success)


def kinds(findings):
    return {f["type"] for f in findings}


class ParseTests(unittest.TestCase):
    def test_repeated_messages_are_counted_and_other_lines_ignored(self):
        logins = parse_log(SAMPLE.read_text().splitlines(), 2026)
        self.assertEqual(len(logins), 14)

    def test_iso_timestamps(self):
        line = ("2026-01-01T12:00:00.123456+05:30 host sshd-session[1]: "
                "Failed password for invalid user bob from 2001:db8::1 port 22 ssh2")
        login = parse_log([line])[0]
        self.assertEqual((login.user, login.ip, login.time.hour), ("bob", "2001:db8::1", 12))


class AnalyzeTests(unittest.TestCase):
    def test_brute_force_at_threshold(self):
        self.assertEqual(analyze([attempt(0)] * 4), [])
        self.assertEqual(kinds(analyze([attempt(0)] * 5)), {"brute_force"})

    def test_slow_failures_are_not_flagged(self):
        self.assertEqual(analyze([attempt(i * 11) for i in range(8)]), [])

    def test_success_after_failures_is_high(self):
        findings = analyze([attempt(0)] * 5 + [attempt(1, success=True)])
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertEqual(kinds(findings), {"possible_compromise", "brute_force"})

    def test_late_success_is_not_a_compromise(self):
        findings = analyze([attempt(0)] * 5 + [attempt(60, success=True)])
        self.assertEqual(kinds(findings), {"brute_force"})

    def test_username_guessing(self):
        findings = analyze([attempt(0, user=name) for name in "abcd"])
        self.assertEqual(kinds(findings), {"username_guessing"})

    def test_ips_are_counted_separately(self):
        self.assertEqual(analyze([attempt(0, ip=f"192.0.2.{i}") for i in range(9)]), [])


if __name__ == "__main__":
    unittest.main()
