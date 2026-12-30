# LogSentry – Authentication Log Analyzer 🔐

## Overview

LogSentry is a beginner-friendly Python cybersecurity project that analyzes authentication logs and extracts useful information about login activity.

It identifies successful and failed login attempts, counts malformed records, and generates a summary of authentication activity.

## Features

- Reads authentication logs line by line.
- Extracts timestamps, usernames, IP addresses and login statuses.
- Uses Python regular expressions with named groups.
- Stores parsed records in dictionaries.
- Counts successful and failed login attempts.
- Detects and skips malformed log entries.
- Handles missing files and permission errors.
- Supports custom log file paths through argparse.

## Technologies Used

- Python 3
- Regular Expressions (`re`)
- File Handling
- Dictionaries and Lists
- Argparse

## Project Structure

```text
LogSentry/
├── logsentry.py
├── sample_auth.log
└── README.md
```

## Installation

1. Install Python 3.
2. Clone this repository.
3. Navigate into the project directory.

## Usage

Run using the default sample log:

```bash
python logsentry.py
```

Specify a custom log file:

```bash
python logsentry.py sample_auth.log
```

## Example Log Format

```text
2026-12-21 08:30:15 username=raphael ip=192.168.1.10 status=SUCCESS
2026-12-21 08:31:20 username=john ip=192.168.1.15 status=FAILED
```

## Learning Outcomes

Through this project, I practised:

- Python file handling.
- Reading files line by line.
- Regular expressions.
- Data extraction and dictionary manipulation.
- Basic authentication log analysis.
- Error handling.
- Command-line argument parsing.

## Week 2 – Brute-force Login Detection

### New Features

This week, LogSentry was upgraded to detect repeated failed authentication attempts using a sliding time-window approach.

Implemented features:

- Counts failed login attempts per IP address.
- Counts failed login attempts per username.
- Displays the top five IP addresses by failed login count.
- Displays the top five usernames by failed login count.
- Detects five or more failed login attempts within a configurable two-minute window.
- Uses Python's `datetime`, `Counter`, and `deque`.
- Supports configurable detection thresholds.
- Includes automated tests using pytest.

### Detection Logic

Default configuration:

- Failure threshold: 5 attempts.
- Time window: 2 minutes.

An IP address or username is flagged when it reaches the configured number of failed attempts within the specified time window.

### Testing

Automated tests cover:

1. Detecting repeated failures within the time window.
2. Ignoring failures spread over an hour.
3. Detecting repeated attempts against one username from different IP addresses.
4. Ignoring successful logins.
5. Skipping malformed records.

Run tests:

```bash
python -m pytest -v

```
## Week 3: Linux Authentication Log Analysis & Report Export

### Overview

In Week 3, LogSentry was enhanced to support Linux authentication logs (`auth.log`) alongside the original custom authentication log format.

The application can now analyze different authentication log formats, identify suspicious login activity, handle common file errors, and export security alerts into CSV and JSON reports.

### New Features

**1. Multiple Log Format Support**
- Custom authentication log parsing.
- Linux SSH authentication log parsing (`auth.log`).
- Selectable log format using the `--format` command-line argument.

**2. Improved Error Handling**
- Handles missing log files.
- Handles empty log files.
- Handles unreadable or invalidly encoded files.
- Skips malformed log entries without stopping analysis.

**3. Security Alert Reporting**

Detected brute-force activity is displayed in a structured terminal table containing:
- Timestamp
- IP address
- Username
- Number of failed attempts
- Detection rule name

**4. CSV and JSON Export**

Security alerts are automatically exported into:

- `alerts.csv` – structured alerts for spreadsheets and further analysis.
- `alerts.json` – structured JSON data for integration with other applications.

### Running LogSentry

Analyze a custom authentication log:

```bash
python logsentry.py sample_auth.log --format custom
```

Analyze a Linux authentication log:

```bash
python logsentry.py sample_auth_linux.log --format linux
```

Display available command-line options:

```bash
python logsentry.py --help
```

### Automated Testing

The project uses `pytest` to verify core functionality.

Run the tests:

```bash
python -m pytest -v
```

**Test results:** 5 tests passed, covering:

- Detection of repeated failed logins.
- Handling failures spread outside the detection window.
- Detection of repeated failures for a username.
- Ignoring successful logins.
- Skipping malformed log entries.

### Example Output

The Linux authentication log sample produced:

| Metric | Result |
|---|---:|
| Valid records | 8 |
| Successful logins | 2 |
| Failed logins | 6 |
| Malformed lines | 0 |
| IP brute-force alerts | 1 |
| Username brute-force alerts | 1 |

### Technologies Used

- Python
- Regular Expressions (`re`)
- `argparse`
- `collections`
- `datetime`
- `csv`
- `json`
- `pytest`

### Learning Outcomes

Through this week's assignment, I gained practical experience in:

- Parsing Linux SSH authentication logs.
- Working with different log formats.
- Handling file-related exceptions.
- Generating structured security reports.
- Writing and running automated tests.
- Improving command-line security tools.

**Week 3 Status: Completed**</

### Ethical Considerations

All authentication records used in this project are generated sample data. The project is designed for defensive security learning and does not target unauthorized systems.

Scanning or attacking systems that you do not own or have explicit written permission to test is illegal.

This project uses only generated sample authentication logs. It does not access real systems, collect real credentials, or analyze unauthorized data.
## Internship

This project was built during the remote [cybersecurity internship](https://www.skill-me-intern.in/internships/cybersecurity?utm_source=github&utm_medium=readme&utm_campaign=project_readme) at [SkillMe](https://www.skill-me-intern.in/?utm_source=github&utm_medium=readme). Each weekly milestone was reviewed and approved by the SkillMe team.

[![SkillMe cybersecurity internship](https://img.shields.io/static/v1?label=SkillMe&message=cybersecurity%20internship&color=4f46e5)](https://www.skill-me-intern.in/portfolio.html?student_id=3682)

Verified Proof of Work: https://www.skill-me-intern.in/portfolio.html?student_id=3682

## Author

Bonface Mwongera

## Project Status

Completed – Beginner Python Cybersecurity Project.
