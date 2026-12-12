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