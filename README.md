# LogSentry: Log Parser (Week 1)

A simple Python script that reads a login log file line by line and extracts the timestamp, username, IP address and status (SUCCESS or FAILED) using regular expressions.

## Legal and Ethical Note

Scanning or attacking systems you do not own, or do not have written permission to test, is illegal. This project uses only generated sample logs made up by me. No real system or real user data was used.

## Files

- `sample_auth.log` - 55 made-up log lines (including 2 malformed lines)
- `logentry.py` - the parser script

## How to Run

python logentry.py

## What It Does

- Prints each line of the log file
- Extracts timestamp, user, IP and status with a regex
- Stores each parsed line as a dictionary in a list
- Skips and counts malformed lines without crashing
- Prints a summary: total lines, successful logins, failed logins, skipped lines

## Output Summary

![Summary screenshot](summary.png)
---

# LogSentry: Repeated Failed Login Detector (Week 2)

Builds on Week 1. Counts failed logins per IP and per user, and flags an IP with 5 or more failures within a 2 minute window (brute-force detection).

## New Files

- `detector.py` - the detection script
- `test_detector.py` - pytest tests

## How to Run

python detector.py

## How to Test

pytest

## What It Does

- Parses timestamps into datetime objects
- Prints the top 5 IPs and users by failed logins
- Flags an IP with 5+ failures within 2 minutes using a sliding time window
- THRESHOLD and WINDOW_MINUTES are set at the top of detector.py, so they can be changed in one place
- Tests cover a burst (flagged), failures spread over an hour (not flagged), and below threshold (not flagged)

## Result

The sample log includes a burst from 203.0.113.50 (6 failures in under a minute), which is flagged. IPs whose failures are spread over hours are not flagged.
---

# LogSentry: Real Log Formats and Alert Reports (Week 3)

Adds a second parser for Linux auth.log (sshd) lines, a --format option, error handling, and exports.

## How to Run

python detector.py --file sample_auth.log --format simple
python detector.py --file sample_linux_auth.log --format linux

## What It Does

- Supports two log formats (simple and linux)
- Handles missing, empty and malformed files with clear messages
- Exports alerts to alerts.csv and alerts.json (time, ip, user, count, rule)
- Prints a summary table in the terminal

## Note

All logs are made-up samples. No real usernames or IPs are included.
---

# LogSentry: Dashboard and Incident Summary (Week 4)

A Streamlit dashboard that visualises login activity and alerts, plus a short incident report written from the sample data.

## Features

- Upload a log file (simple or linux format)
- Summary numbers: total logins, failures, successes and alerts
- Chart of failed logins per minute
- Table of flagged IPs (5+ failures within 2 minutes)
- `INCIDENT.md` with a timeline and 5 recommendations

## Files

- `app.py` - the Streamlit dashboard
- `INCIDENT.md` - incident summary and recommendations
- `test_week4.py` - tests for the dashboard logic
- `requirements.txt` - Python dependencies

## Setup

pip install -r requirements.txt

## Run

streamlit run app.py

Then upload `sample_auth.log` (simple format) or `sample_linux_auth.log` (linux format).

## Test

pytest

## Screenshot

![Dashboard](week4_dashboard.png)

## Ethical Note

All logs in this project are made-up samples. No real users, IPs or systems were used. Only analyse logs from systems you own or have written permission to test.