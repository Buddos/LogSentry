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

## Legal and Ethical Considerations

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
