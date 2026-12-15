import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# ---- Config: yahan se change karo ----
THRESHOLD = 5          # itne ya zyada failures
WINDOW_MINUTES = 2     # is time window ke andar
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
# --------------------------------------

# Log line example:
# 2026-12-15 10:00:01 FAILED_LOGIN user=admin ip=10.0.0.5
LINE_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}).*?FAILED.*?user=(\S+).*?ip=(\S+)"
)


def parse_log(lines):
    """Lines ko (datetime, user, ip) events mein convert karo, time ke hisaab se sorted."""
    events = []
    for line in lines:
        m = LINE_RE.search(line)
        if m:
            ts = datetime.strptime(m.group(1), TIME_FORMAT)
            events.append((ts, m.group(2), m.group(3)))
    events.sort(key=lambda e: e[0])
    return events


def count_by_ip(events):
    return Counter(ip for _, _, ip in events)


def count_by_user(events):
    return Counter(user for _, user, _ in events)


def flag_ips(events, threshold=THRESHOLD, window_minutes=WINDOW_MINUTES):
    """Wo IPs return karo jinke `threshold` failures window ke andar hon."""
    window = timedelta(minutes=window_minutes)
    times_by_ip = defaultdict(list)
    for ts, _, ip in events:
        times_by_ip[ip].append(ts)

    flagged = set()
    for ip, times in times_by_ip.items():
        times.sort()
        for i in range(len(times) - threshold + 1):
            if times[i + threshold - 1] - times[i] <= window:
                flagged.add(ip)
                break
    return flagged


def main(path="sample_auth.log"):
    with open(path) as f:
        events = parse_log(f)

    print("Top 5 IPs by failed logins:")
    for ip, n in count_by_ip(events).most_common(5):
        print(f"  {ip}: {n}")

    print("\nTop 5 users by failed logins:")
    for user, n in count_by_user(events).most_common(5):
        print(f"  {user}: {n}")

    print(f"\nFlagged IPs ({THRESHOLD}+ failures in {WINDOW_MINUTES} min):")
    for ip in sorted(flag_ips(events)):
        print(f"  ALERT: {ip}")


if __name__ == "__main__":
    main()
