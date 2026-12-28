
from datetime import datetime, timedelta

from logsentry import detect_brute_force, parse_logs


def make_record(seconds, ip="192.168.1.50",
                username="john", status="FAILED"):

    return {
        "timestamp": datetime(2026, 12, 21, 10, 0, 0)
                    + timedelta(seconds=seconds),
        "username": username,
        "ip": ip,
        "status": status
    }


# Test 1: Five failures within two minutes should trigger an alert
def test_detects_brute_force():

    records = [
        make_record(0),
        make_record(15),
        make_record(30),
        make_record(45),
        make_record(60)
    ]

    alerts = detect_brute_force(records)

    assert any(
        alert["type"] == "IP"
        and alert["value"] == "192.168.1.50"
        for alert in alerts
    )


# Test 2: Five failures spread over an hour should not trigger an alert
def test_does_not_flag_spread_out_failures():

    records = [
        make_record(0),
        make_record(900),
        make_record(1800),
        make_record(2700),
        make_record(3600)
    ]

    alerts = detect_brute_force(records)

    assert alerts == []


# Test 3: Five failures from different IPs against one user
# should flag the username
def test_detects_repeated_user_failures():

    records = [
        make_record(0, "192.168.1.10"),
        make_record(10, "192.168.1.11"),
        make_record(20, "192.168.1.12"),
        make_record(30, "192.168.1.13"),
        make_record(40, "192.168.1.14")
    ]

    alerts = detect_brute_force(records)

    assert any(
        alert["type"] == "USER"
        and alert["value"] == "john"
        for alert in alerts
    )


# Test 4: Successful logins should not count as failures
def test_ignores_successful_logins():

    records = [
        make_record(0, status="SUCCESS"),
        make_record(10, status="SUCCESS"),
        make_record(20, status="SUCCESS"),
        make_record(30, status="SUCCESS"),
        make_record(40, status="SUCCESS")
    ]

    alerts = detect_brute_force(records)

    assert alerts == []


# Test 5: Malformed records should be skipped
def test_skips_malformed_lines(tmp_path):

    log_file = tmp_path / "test.log"

    log_file.write_text(
        "2026-12-21 10:00:00 username=john "
        "ip=192.168.1.50 status=FAILED\n"
        "INVALID RECORD\n"
        "2026-12-21 username=john "
        "ip=192.168.1.50 status=FAILED\n",
        encoding="utf-8"
    )

    records, malformed = parse_logs(str(log_file))

    assert len(records) == 1
    assert malformed == 2
