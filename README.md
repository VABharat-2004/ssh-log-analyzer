# SSH Log Analyzer

A Python command-line tool that reads a Linux SSH login log and reports signs of an attack. It uses only the standard library.

| Finding | Severity | Default rule |
|---|---|---|
| Possible compromise | HIGH | A login succeeds after 5 or more failures from the same IP within 10 minutes |
| Brute force | MEDIUM | 5 or more failed logins from one IP within 10 minutes |
| Username guessing | MEDIUM | 4 or more usernames tried from one IP within 10 minutes |

## Run it

Tested with Python 3.13.

```
python analyzer.py sample_auth.log
```

```
Checked 14 login attempts, 3 finding(s)
[HIGH] possible_compromise from 203.0.113.5: login succeeded after repeated failures: root
[MEDIUM] username_guessing from 198.51.100.7: 4 different usernames within 10 minutes
[MEDIUM] brute_force from 203.0.113.5: 6 failed logins within 10 minutes
```

The sample log is made up and uses IP addresses reserved for documentation.

Options: `--threshold`, `--window`, `--users`, `--year` and `--json`. The exit code is 0 for no findings, 1 for findings and 2 if the log can't be read.

## Test it

```
python -m unittest
```

## Limitations

- An attack spread across many IP addresses is not detected.
- Older logs don't record the year, so a log that runs from December into January is sorted incorrectly.
- A finding is a reason to investigate, not proof of an attack.
