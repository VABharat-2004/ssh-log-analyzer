"""Find suspicious SSH login activity in a Linux auth log.

Usage: python analyzer.py sample_auth.log
"""
import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

LINE = re.compile(
    r"^(?P<time>[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) .*?sshd(?:-session)?\[\d+\]: "
    r"(?:message repeated (?P<repeat>\d+) times: \[ )?"
    r"(?P<result>Failed|Accepted) \S+ for (?:invalid user )?(?P<user>.*?) from (?P<ip>\S+) port \d+"
)


@dataclass
class Login:
    time: datetime
    user: str
    ip: str
    success: bool


def parse_time(text, year):
    if text[0].isdigit():
        # Drop the UTC offset so all times in one log compare the same way.
        return datetime.fromisoformat(text).replace(tzinfo=None)
    # Traditional syslog timestamps do not include a year.
    return datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")


def parse_log(lines, year=None):
    """Return the SSH login attempts found in lines, oldest first."""
    year = year or datetime.now().year
    logins = []
    for line in lines:
        match = LINE.match(line)
        if not match:
            continue
        login = Login(
            parse_time(match["time"], year), match["user"], match["ip"],
            match["result"] == "Accepted",
        )
        logins.extend([login] * int(match["repeat"] or 1))
    return sorted(logins, key=lambda login: login.time)


def analyze(logins, threshold=5, window_minutes=10, user_threshold=4):
    """Return a list of findings, most serious first."""
    window = timedelta(minutes=window_minutes)
    by_ip = defaultdict(list)
    for login in logins:
        by_ip[login.ip].append(login)

    findings = []
    for ip, attempts in by_ip.items():
        recent = []  # failures inside the sliding time window
        most_failures = 0
        most_users = 0
        compromised = set()
        for attempt in attempts:
            recent = [f for f in recent if attempt.time - f.time <= window]
            if attempt.success:
                if len(recent) >= threshold:
                    compromised.add(attempt.user)
            else:
                recent.append(attempt)
                most_failures = max(most_failures, len(recent))
                most_users = max(most_users, len({f.user for f in recent}))

        def add(severity, kind, detail):
            findings.append({"severity": severity, "type": kind, "ip": ip, "detail": detail})

        if compromised:
            add("HIGH", "possible_compromise",
                f"login succeeded after repeated failures: {', '.join(sorted(compromised))}")
        if most_failures >= threshold:
            add("MEDIUM", "brute_force",
                f"{most_failures} failed logins within {window_minutes} minutes")
        if most_users >= user_threshold:
            add("MEDIUM", "username_guessing",
                f"{most_users} different usernames within {window_minutes} minutes")

    return sorted(findings, key=lambda f: (f["severity"] != "HIGH", f["ip"], f["type"]))


def positive_int(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description="Find suspicious SSH logins in an auth log.")
    parser.add_argument("logfile")
    parser.add_argument("--threshold", type=positive_int, default=5, help="failures that count as brute force")
    parser.add_argument("--window", type=positive_int, default=10, help="time window in minutes")
    parser.add_argument("--users", type=positive_int, default=4, help="usernames that count as guessing")
    parser.add_argument("--year", type=positive_int, help="year for logs that do not record one")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    args = parser.parse_args(argv)

    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as file:
            logins = parse_log(file, args.year)
    except OSError as error:
        print(f"Cannot read log: {error}", file=sys.stderr)
        return 2

    findings = analyze(logins, args.threshold, args.window, args.users)
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        print(f"Checked {len(logins)} login attempts, {len(findings)} finding(s)")
        for f in findings:
            print(f"[{f['severity']}] {f['type']} from {f['ip']}: {f['detail']}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
