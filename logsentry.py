
import re
import argparse
import csv
import json

from datetime import datetime, timedelta
from collections import Counter, defaultdict, deque


# 1. DETECTION CONFIGURATION
FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2

CSV_OUTPUT = "alerts.csv"
JSON_OUTPUT = "alerts.json"



# 2. CUSTOM LOG FORMAT
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[A-Za-z0-9_.-]+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)



# 3. LINUX AUTH.LOG FORMAT
LINUX_LOG_PATTERN = re.compile(
    r"^(?P<month>[A-Za-z]{3}) "
    r"(?P<day>\s?\d{1,2}) "
    r"(?P<time>\d{2}:\d{2}:\d{2}) "
    r"(?P<hostname>\S+) "
    r"sshd\[\d+\]: "
    r"(?P<result>Failed password|Accepted password|Accepted publickey) "
    r"for (?:invalid user )?"
    r"(?P<username>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"port \d+ ssh2$"
)



# 4. PARSE CUSTOM LOGS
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


# 5. PARSE LINUX AUTH.LOG FILES
def parse_linux_logs(file_path):

    records = []
    malformed = 0

    with open(file_path, "r", encoding="utf-8") as file:

        for line in file:

            line = line.strip()

            if not line:
                continue

            match = LINUX_LOG_PATTERN.match(line)

            if not match:
                malformed += 1
                continue

            data = match.groupdict()

            try:

                current_year = datetime.now().year

                timestamp = datetime.strptime(
                    f"{current_year} {data['month']} "
                    f"{data['day'].strip()} {data['time']}",
                    "%Y %b %d %H:%M:%S"
                )

            except ValueError:
                malformed += 1
                continue

            status = (
                "FAILED"
                if data["result"] == "Failed password"
                else "SUCCESS"
            )

            records.append({
                "timestamp": timestamp,
                "username": data["username"],
                "ip": data["ip"],
                "status": status
            })

    return records, malformed



# 6. COUNT FAILED LOGINS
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



# 7. BRUTE-FORCE DETECTION
def detect_brute_force(
    records,
    threshold=FAILURE_THRESHOLD,
    window_minutes=TIME_WINDOW_MINUTES
):

    window = timedelta(minutes=window_minutes)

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

        
        # CHECK IP ADDRESS
        ip_queue = ip_events[ip]
        ip_queue.append(timestamp)

        while ip_queue and timestamp - ip_queue[0] > window:
            ip_queue.popleft()

        if len(ip_queue) == threshold:

            alerts.append({
                "type": "IP",
                "value": ip,
                "attempts": len(ip_queue),
                "window_minutes": window_minutes,
                "time": timestamp,
                "ip": ip,
                "user": username,
                "count": len(ip_queue),
                "rule_name": "IP_FAILED_LOGIN_BURST"
            })

       
       
        # CHECK USERNAME
        user_queue = user_events[username]
        user_queue.append(timestamp)

        while user_queue and timestamp - user_queue[0] > window:
            user_queue.popleft()

        if len(user_queue) == threshold:

            alerts.append({
                "type": "USER",
                "value": username,
                "attempts": len(user_queue),
                "window_minutes": window_minutes,
                "time": timestamp,
                "ip": ip,
                "user": username,
                "count": len(user_queue),
                "rule_name": "USER_FAILED_LOGIN_BURST"
            })

    return alerts



# 8. EXPORT ALERTS TO CSV AND JSON
def export_alerts(alerts):

    csv_fields = [
        "time",
        "ip",
        "user",
        "count",
        "rule_name"
    ]

    export_records = []

    for alert in alerts:

        export_records.append({
            "time": alert["time"].strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "ip": alert["ip"],
            "user": alert["user"],
            "count": alert["count"],
            "rule_name": alert["rule_name"]
        })

    # EXPORT CSV
    with open(
        CSV_OUTPUT,
        "w",
        newline="",
        encoding="utf-8"
    ) as csv_file:

        writer = csv.DictWriter(
            csv_file,
            fieldnames=csv_fields
        )

        writer.writeheader()
        writer.writerows(export_records)

    # EXPORT JSON
    with open(
        JSON_OUTPUT,
        "w",
        encoding="utf-8"
    ) as json_file:

        json.dump(
            export_records,
            json_file,
            indent=4
        )

    print("\nReports exported successfully:")
    print(f"- {CSV_OUTPUT}")
    print(f"- {JSON_OUTPUT}")



# 9. PRINT SUMMARY TABLE
def print_alert_table(alerts):

    print("\nSecurity Alerts")
    print("=" * 100)

    if not alerts:
        print("No suspicious login activity detected.")
        return

    headers = ["TIME", "IP ADDRESS", "USER", "COUNT", "RULE"]

    print(
        f"{headers[0]:<20}"
        f"{headers[1]:<20}"
        f"{headers[2]:<15}"
        f"{headers[3]:<10}"
        f"{headers[4]}"
    )

    print("-" * 100)

    for alert in alerts:

        time_value = alert["time"].strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        print(
            f"{time_value:<20}"
            f"{alert['ip']:<20}"
            f"{alert['user']:<15}"
            f"{alert['count']:<10}"
            f"{alert['rule_name']}"
        )

    print("=" * 100)



# 10. MAIN ANALYZER
def analyze_logs(file_path, log_format="custom"):

    print("\nLogSentry - Authentication Log Analyzer")
    print("=" * 60)

    try:

        # Select the correct parser
        if log_format == "linux":
            records, malformed = parse_linux_logs(file_path)

        else:
            records, malformed = parse_logs(file_path)

    except FileNotFoundError:
        print(f"Error: File '{file_path}' was not found.")
        return

    except PermissionError:
        print("Error: Permission denied. Check file permissions.")
        return

    except UnicodeDecodeError:
        print("Error: File contains unreadable text encoding.")
        return

    except OSError as error:
        print(f"Error reading file: {error}")
        return

    # Handle empty files
    if not records and malformed == 0:

        print("The log file is empty or contains only blank lines.")

        try:
            export_alerts([])

        except OSError as error:
            print(f"Error exporting reports: {error}")

        return

    # Handle files with no valid records
    if not records and malformed > 0:

        print("No valid authentication records were found.")
        print(f"Malformed lines: {malformed}")

        try:
            export_alerts([])

        except OSError as error:
            print(f"Error exporting reports: {error}")

        return

    # Authentication statistics
    successful = sum(
        record["status"] == "SUCCESS"
        for record in records
    )

    failed = sum(
        record["status"] == "FAILED"
        for record in records
    )

    # PRINT AUTHENTICATION SUMMARY
    print("\nAUTHENTICATION SUMMARY")
    print("-" * 60)

    print(f"Log file: {file_path}")
    print(f"Format: {log_format}")
    print(f"Valid records: {len(records)}")
    print(f"Successful logins: {successful}")
    print(f"Failed logins: {failed}")
    print(f"Malformed lines: {malformed}")

    # COUNT FAILURES
    ip_counts, user_counts = count_failed_logins(records)

    print("\nTOP 5 IP ADDRESSES")
    print("-" * 60)

    for ip, count in ip_counts.most_common(5):
        print(f"{ip:<20} {count} failures")

    print("\nTOP 5 USERS")
    print("-" * 60)

    for username, count in user_counts.most_common(5):
        print(f"{username:<20} {count} failures")

    # DETECT SUSPICIOUS ACTIVITY
    alerts = detect_brute_force(records)

    # PRINT ALERT TABLE
    print_alert_table(alerts)

    # EXPORT REPORTS
    try:
        export_alerts(alerts)

    except OSError as error:
        print(f"Error exporting reports: {error}")

    print("\nAnalysis complete.")



# 11. COMMAND-LINE INTERFACE
def main():

    parser = argparse.ArgumentParser(
        description="LogSentry Authentication Log Analyzer"
    )

    parser.add_argument(
        "logfile",
        nargs="?",
        default="sample_auth.log",
        help="Authentication log file path"
    )

    parser.add_argument(
        "--format",
        choices=["custom", "linux"],
        default="custom",
        help="Choose the log format"
    )

    args = parser.parse_args()

    analyze_logs(
        args.logfile,
        args.format
    )


if __name__ == "__main__":
    main()
