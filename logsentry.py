
import re
import argparse
from datetime import datetime, timedelta
from collections import Counter, defaultdict, deque


# DETECTION CONFIGURATION
FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[A-Za-z0-9_.-]+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)



# READ AND PARSE LOGS
def parse_logs(file_path):

    records = []
    malformed = 0

    with open(file_path, "r", encoding="utf-8") as file:

        for line in file:

            line = line.strip()

            if not line:
                continue

            match = LOG_PATTERN.match(line)

            if not match:
                malformed += 1
                continue

            record = match.groupdict()

            try:
                record["timestamp"] = datetime.strptime(
                    record["timestamp"],
                    "%Y-%m-%d %H:%M:%S"
                )
            except ValueError:
                malformed += 1
                continue

            records.append(record)

    return records, malformed



# COUNT FAILED LOGINS
def count_failed_logins(records):

    failed_records = [
        record for record in records
        if record["status"] == "FAILED"
    ]

    ip_counts = Counter(
        record["ip"] for record in failed_records
    )

    user_counts = Counter(
        record["username"] for record in failed_records
    )

    return ip_counts, user_counts


# SLIDING WINDOW DETECTION
def detect_brute_force(records, threshold=FAILURE_THRESHOLD,
                       window_minutes=TIME_WINDOW_MINUTES):

    window = timedelta(minutes=window_minutes)

    # Store failure timestamps by IP and username
    ip_events = defaultdict(deque)
    user_events = defaultdict(deque)

    alerts = []

    # Process events chronologically
    sorted_records = sorted(
        records,
        key=lambda record: record["timestamp"]
    )

    for record in sorted_records:

        if record["status"] != "FAILED":
            continue

        timestamp = record["timestamp"]
        ip = record["ip"]
        username = record["username"]

        # Check IP address
        ip_queue = ip_events[ip]
        ip_queue.append(timestamp)

        while ip_queue and timestamp - ip_queue[0] > window:
            ip_queue.popleft()

        if len(ip_queue) == threshold:
            alerts.append({
                "type": "IP",
                "value": ip,
                "attempts": len(ip_queue),
                "window_minutes": window_minutes
            })

        # Check username
        user_queue = user_events[username]
        user_queue.append(timestamp)

        while user_queue and timestamp - user_queue[0] > window:
            user_queue.popleft()

        if len(user_queue) == threshold:
            alerts.append({
                "type": "USER",
                "value": username,
                "attempts": len(user_queue),
                "window_minutes": window_minutes
            })

    return alerts


# MAIN ANALYZER
def analyze_logs(file_path):

    print("\nLogSentry - Brute-force Login Detector")
    print("=" * 50)

    try:
        records, malformed = parse_logs(file_path)

    except FileNotFoundError:
        print(f"Error: File '{file_path}' was not found.")
        return

    except PermissionError:
        print("Error: Permission denied.")
        return

    successful = sum(
        record["status"] == "SUCCESS" for record in records
    )

    failed = sum(
        record["status"] == "FAILED" for record in records
    )

    print("\nAuthentication Summary")
    print("-" * 50)

    print(f"Valid records: {len(records)}")
    print(f"Successful logins: {successful}")
    print(f"Failed logins: {failed}")
    print(f"Malformed lines: {malformed}")

    # Count failures
    ip_counts, user_counts = count_failed_logins(records)

    print("\nTop 5 IP Addresses by Failed Logins")
    print("-" * 50)

    for ip, count in ip_counts.most_common(5):
        print(f"{ip}: {count} failures")

    print("\nTop 5 Users by Failed Logins")
    print("-" * 50)

    for username, count in user_counts.most_common(5):
        print(f"{username}: {count} failures")

    # Detect suspicious activity
    alerts = detect_brute_force(records)

    print("\nBrute-force Detection Alerts")
    print("-" * 50)

    if alerts:

        for alert in alerts:
            print(
                f"[ALERT] {alert['type']} "
                f"{alert['value']} recorded "
                f"{alert['attempts']} failures within "
                f"{alert['window_minutes']} minutes."
            )

    else:
        print("No suspicious login bursts detected.")

    print("\nAnalysis complete.")


# COMMAND-LINE INTERFACE
def main():

    parser = argparse.ArgumentParser(
        description="LogSentry Brute-force Login Detector"
    )

    parser.add_argument(
        "logfile",
        nargs="?",
        default="sample_auth.log",
        help="Authentication log file path"
    )

    args = parser.parse_args()

    analyze_logs(args.logfile)


if __name__ == "__main__":
    main()
