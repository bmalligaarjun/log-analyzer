import csv
import re
from collections import defaultdict
from datetime import datetime, timedelta

THRESHOLD = 3
WINDOW = timedelta(seconds=60)
YEAR = 2026  # these log lines don't include the year
pattern = re.compile(r"Failed password for .* from (\S+) port")
attempts = defaultdict(list)

with open("auth.log") as log:
    for line in log:
        match = pattern.search(line)
        if match:
            time = datetime.strptime(f"{YEAR} {line[:15]}", "%Y %b %d %H:%M:%S")
            attempts[match.group(1)].append(time)

with open("report.csv", "w", newline="") as file:
    writer = csv.writer(file)
    writer.writerow(["ip", "total_failures", "max_in_60s", "status"])

    for ip, times in attempts.items():
        times.sort()
        start = 0
        peak = 0
        for end in range(len(times)):
            while times[end] - times[start] > WINDOW:
                start += 1
            peak = max(peak, end - start + 1)

        status = "SUSPICIOUS" if peak >= THRESHOLD else "ok"
        writer.writerow([ip, len(times), peak, status])
        print(f"{ip}: {peak} failures within 60s ({status})")

print("Saved report.csv")
