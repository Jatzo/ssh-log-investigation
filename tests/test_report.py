import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
SCRIPT = ROOT / "ssh_report.py"


def run(log, env=None):
    # Output goes through a pipe, as it does when the report is saved or piped on.
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(log)], capture_output=True, env=env
    )


def report(log, env=None):
    result = run(log, env)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    return result.stdout.decode("utf-8", errors="replace")


def test_bad_log_counts():
    out = report(ROOT / "test-logs" / "bad.log")
    assert "Total lines:                    13" in out
    assert "Unknown username tried:       4" in out
    assert "Real username, no key:        1" in out
    assert "Different attacking IPs:      5" in out
    assert "Attack lines with a bad time: 1" in out


def test_empty_log():
    out = report(ROOT / "test-logs" / "empty.log")
    assert "No attacks with a readable time." in out


def test_missing_file():
    result = run(ROOT / "nope.log")
    assert result.returncode == 1
    assert b"No log file at" in result.stdout


def test_broken_bytes_in_a_username_do_not_crash():
    # cp1252 is what a Windows pipe uses. It has no replacement mark, so the
    # report must print "?" instead. Setting it here makes the test the same on
    # any OS.
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    out = report(ROOT / "test-logs" / "bad.log", env)
    assert "caf?" in out


def test_breakin_log_counts_the_attacker_login():
    # breakin.log is made up, with documentation addresses only. 203.0.113.50
    # attacks 6 times and then logs in with a key; 198.51.100.7 is a normal
    # login. It exists so the login-after-attacks detection has
    # something to find. The report itself only counts.
    out = report(ROOT / "test-logs" / "breakin.log")
    assert "Unknown username tried:       9" in out
    assert "Real username, no key:        6" in out
    assert "Different attacking IPs:      2" in out
    assert "With a key:                   2" in out
    assert "      6  203.0.113.50" in out


def test_a_real_username_that_disconnects_still_counts_as_an_attack():
    # sshd ends a real-username attempt with one of four phrases before
    # "authenticating user". breakin.log has one each of "Disconnected from",
    # "Connection reset by" and "Disconnecting", all from 203.0.113.60.
    out = report(ROOT / "test-logs" / "breakin.log")
    assert "      9  203.0.113.60" in out
    assert "  03:00      9" in out


def test_older_time_format_counts_and_a_username_cannot_fake_a_login():
    # bad.log holds a real ISO login, a real login and an attack in the older
    # "Dec  3 07:00:00" form, and a closed connection whose username is
    # "Accepted publickey for root". Two key logins is right: 3 means the fake
    # one counted, 1 means the older form was missed.
    out = report(ROOT / "test-logs" / "bad.log")
    assert "With a key:                   2" in out
    assert "Attack lines with a bad time: 1" in out
    assert "  07:00      1" in out


def test_username_cannot_fake_an_attack():
    # bad.log holds a closed connection whose username repeats "Invalid user ... from".
    out = report(ROOT / "test-logs" / "bad.log")
    assert "Unknown username tried:       4" in out
    assert "203.0.113.30" not in out


def test_an_sshd_line_with_no_pattern_is_flagged():
    # unknown.log is made up, with documentation addresses only. It holds a
    # normal "Connection from" line, one attack and its "Disconnecting invalid
    # user" line, plus five lines the report has no pattern for. Only the first
    # two words are printed, with a username or address hidden, so neither
    # "root" nor the IPv6 address may appear.
    out = report(ROOT / "test-logs" / "unknown.log")
    assert "      2  Failed publickey" in out.splitlines()
    assert "Connection from" not in out
    assert "root" not in out
    assert "beef" not in out
    assert "Disconnecting invalid" not in out
    assert "      1  User (name hidden)" in out.splitlines()
    assert "      1  Address N" in out.splitlines()
    assert "  5 lines in all. Check them before trusting the totals." in out


def test_a_real_username_line_the_attack_pattern_misses_is_flagged():
    # "Disconnected from" is normal noise, but not when it ends a real-username
    # attempt. unknown.log holds one with no port, which the attack pattern
    # does not match. It must be flagged, not filed as noise.
    out = report(ROOT / "test-logs" / "unknown.log")
    assert "      1  Disconnected from" in out.splitlines()


def test_a_log_the_report_fully_knows_flags_nothing():
    out = report(ROOT / "test-logs" / "breakin.log")
    assert "None. Every sshd line is one the report knows." in out


def test_an_sshd_line_whose_start_is_not_read_is_flagged(tmp_path):
    # A timestamp with a space instead of the "T" fits no pattern, so the line
    # is never counted. It must be flagged, or the report looks clean.
    log = tmp_path / "odd.log"
    log.write_text("2024-12-13 07:00:00 host sshd[12]: Invalid user admin from 203.0.113.5 port 22\n")
    out = report(log)
    assert "      1  (start of line not read)" in out.splitlines()
    assert "None." not in out


def test_a_file_with_no_sshd_lines_does_not_look_clean(tmp_path):
    log = tmp_path / "auth.log.gz"
    log.write_bytes(b"\x1f\x8b\x08\x00 compressed\n")
    out = report(log)
    assert "No sshd lines in this file" in out
    assert "None." not in out
