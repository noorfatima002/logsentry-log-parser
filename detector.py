import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# ---- Config: yahan se change karo ----
THRESHOLD = 5          # itne ya zyada failures
WINDOW_MINUTES = 2     # is time window ke andar
DEFAULT_FILE = "sample_auth.log"
RULE_NAME = "repeated_failed_logins"
# --------------------------------------

# Format 1 (simple): 2026-01-10 08:16:05 LOGIN FAILED user=admin ip=1.2.3.4
SIMPLE_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}).*?FAILED.*?user=(\S+).*?ip=(\S+)"
)
# Format 2 (linux auth.log):
# Dec 15 10:00:01 myvm sshd[1001]: Failed password for invalid user admin from 1.2.3.4 port 4000 ssh2
LINUX_RE = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: "
    r"Failed password for (?:invalid user )?(\S+) from (\S+) port"
)


def parse_simple(line):
    m = SIMPLE_RE.search(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    return ts, m.group(2), m.group(3)


def parse_linux(line):
    m = LINUX_RE.search(line)
    if not m:
        return None
    try:
        # auth.log mein saal nahi hota, is liye current year lagate hain
        ts = datetime.strptime(
            f"{datetime.now().year} {m.group(1)} {m.group(2)} {m.group(3)}",
            "%Y %b %d %H:%M:%S",
        )
    except ValueError:
        return None
    return ts, m.group(4), m.group(5)


PARSERS = {"simple": parse_simple, "linux": parse_linux}


def parse_lines(lines, fmt="simple"):
    """(events, ignored_count) return karo. Events time ke hisaab se sorted."""
    parser = PARSERS[fmt]
    events, ignored = [], 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        event = parser(line)
        if event:
            events.append(event)
        else:
            ignored += 1
    events.sort(key=lambda e: e[0])
    return events, ignored


def parse_log(lines, fmt="simple"):
    return parse_lines(lines, fmt)[0]


def load_events(path, fmt):
    """File parho. Masla ho to saaf message print karke None return karo."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"Error: file '{path}' not found. Check the file name/path.")
        return None
    except PermissionError:
        print(f"Error: no permission to read '{path}'. Try running with sudo.")
        return None
    except IsADirectoryError:
        print(f"Error: '{path}' is a folder, not a log file.")
        return None
    if not any(line.strip() for line in lines):
        print(f"Error: file '{path}' is empty.")
        return None
    events, ignored = parse_lines(lines, fmt)
    if ignored:
        print(f"Note: ignored {ignored} line(s) that are not failed logins or are malformed.")
    if not events:
        print(f"Error: no failed-login lines found. Is --format {fmt} correct?")
        return None
    return events


def count_by_ip(events):
    return Counter(ip for _, _, ip in events)


def count_by_user(events):
    return Counter(user for _, user, _ in events)


def flag_ips(events, threshold=THRESHOLD, window_minutes=WINDOW_MINUTES):
    return {a["ip"] for a in build_alerts(events, threshold, window_minutes)}


def build_alerts(events, threshold=THRESHOLD, window_minutes=WINDOW_MINUTES):
    """Har flagged IP ke liye ek alert dict banao."""
    window = timedelta(minutes=window_minutes)
    by_ip = defaultdict(list)
    for ts, user, ip in events:
        by_ip[ip].append((ts, user))

    alerts = []
    for ip, items in by_ip.items():
        items.sort(key=lambda x: x[0])
        for i in range(len(items) - threshold + 1):
            if items[i + threshold - 1][0] - items[i][0] <= window:
                in_window = [x for x in items if items[i][0] <= x[0] <= items[i][0] + window]
                alerts.append({
                    "time": items[i][0].strftime("%Y-%m-%d %H:%M:%S"),
                    "ip": ip,
                    "user": ",".join(sorted({u for _, u in in_window})),
                    "count": len(in_window),
                    "rule": RULE_NAME,
                })
                break
    return alerts


def export_csv(alerts, path="alerts.csv"):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["time", "ip", "user", "count", "rule"])
        w.writeheader()
        w.writerows(alerts)


def export_json(alerts, path="alerts.json"):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=2)


def print_table(alerts):
    if not alerts:
        print("No alerts. Nothing flagged.")
        return
    header = f"{'TIME':<20} {'IP':<16} {'COUNT':<6} {'USERS'}"
    print(header)
    print("-" * len(header))
    for a in alerts:
        print(f"{a['time']:<20} {a['ip']:<16} {a['count']:<6} {a['user']}")


def main():
    p = argparse.ArgumentParser(description="Failed login detector")
    p.add_argument("--file", default=DEFAULT_FILE, help="log file path")
    p.add_argument("--format", choices=PARSERS.keys(), default="simple")
    p.add_argument("--threshold", type=int, default=THRESHOLD)
    p.add_argument("--window", type=int, default=WINDOW_MINUTES, help="minutes")
    args = p.parse_args()

    events = load_events(args.file, args.format)
    if events is None:
        sys.exit(1)

    print(f"\nParsed {len(events)} failed logins ({args.format} format)\n")
    print("Top 5 IPs:")
    for ip, n in count_by_ip(events).most_common(5):
        print(f"  {ip}: {n}")
    print("\nTop 5 users:")
    for user, n in count_by_user(events).most_common(5):
        print(f"  {user}: {n}")

    alerts = build_alerts(events, args.threshold, args.window)
    print(f"\nAlerts ({args.threshold}+ failures in {args.window} min):\n")
    print_table(alerts)

    export_csv(alerts)
    export_json(alerts)
    print("\nSaved: alerts.csv, alerts.json")


if __name__ == "__main__":
    main()
