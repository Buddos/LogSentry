
import re
import argparse


# Regex pattern for authentication log entries
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[A-Za-z0-9_.-]+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)


def analyze_logs(file_path):

    records = []
    malformed = 0

    successful = 0
    failed = 0

    print("\nLogSentry - Authentication Log Analyzer")
    print("=" * 45)

    try:
        with open(file_path, "r", encoding="utf-8") as file:

            for line in file:

                line = line.strip()

                if not line:
                    continue

                match = LOG_PATTERN.match(line)

                if match:
                    record = match.groupdict()

                    records.append(record)

                    if record["status"] == "SUCCESS":
                        successful += 1

                    elif record["status"] == "FAILED":
                        failed += 1

                else:
                    malformed += 1

    except FileNotFoundError:
        print(f"Error: File '{file_path}' was not found.")
        return

    except PermissionError:
        print("Error: You do not have permission to read this file.")
        return

    # Display parsed records
    print("\nParsed Authentication Records")
    print("-" * 45)

    for record in records:
        print(
            f"Time: {record['timestamp']} | "
            f"User: {record['username']} | "
            f"IP: {record['ip']} | "
            f"Status: {record['status']}"
        )

    # Display summary
    print("\nAuthentication Summary")
    print("-" * 45)

    total_lines = len(records) + malformed

    print(f"Total non-empty lines: {total_lines}")
    print(f"Valid records: {len(records)}")
    print(f"Successful logins: {successful}")
    print(f"Failed logins: {failed}")
    print(f"Malformed lines: {malformed}")


def main():

    parser = argparse.ArgumentParser(
        description="Analyze authentication logs."
    )

    parser.add_argument(
        "logfile",
        nargs="?",
        default="sample_auth.log",
        help="Path to the authentication log file"
    )

    args = parser.parse_args()

    analyze_logs(args.logfile)


if __name__ == "__main__":
    main()
