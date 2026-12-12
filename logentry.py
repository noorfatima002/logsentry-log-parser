import re

pattern = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) LOGIN (?P<status>SUCCESS|FAILED) user=(?P<user>\w+) ip=(?P<ip>[\d.]+)"
)

entries = []
bad_lines = 0
total_lines = 0

with open("sample_auth.log") as f:
    for line in f:
        line = line.strip()
        total_lines += 1
        print(line)
        m = pattern.search(line)
        if m:
            entries.append(m.groupdict())
        else:
            bad_lines += 1

success = sum(1 for e in entries if e["status"] == "SUCCESS")
failed = sum(1 for e in entries if e["status"] == "FAILED")

print("\n--- Summary ---")
print("Total lines:", total_lines)
print("Successful logins:", success)
print("Failed logins:", failed)
print("Skipped bad lines:", bad_lines)