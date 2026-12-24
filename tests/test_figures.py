import json
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).parent.parent
START = datetime(2026, 12, 13)


def invalid(time, ip, username="admin"):
    return f"{time.isoformat()}+00:00 server sshd-session[1]: Invalid user {username} from {ip} port 40001"


def real(time, ip, ending="Connection closed by", username="root"):
    return f"{time.isoformat()}+00:00 server sshd-session[1]: {ending} authenticating user {username} {ip} port 40001 [preauth]"


def login(time, ip, username="deploy", method="publickey"):
    return f"{time.isoformat()}+00:00 server sshd-session[1]: Accepted {method} for {username} from {ip} port 40001 ssh2"


def found(time, ip):
    stamp = time.strftime("%Y-%m-%d %H:%M:%S,000")
    return f"{stamp} fail2ban.filter         [9]: INFO    [sshd] Found {ip} - {time}"


def ban(time, ip, action="Ban"):
    stamp = time.strftime("%Y-%m-%d %H:%M:%S,000")
    return f"{stamp} fail2ban.actions        [9]: NOTICE  [sshd] {action} {ip}"


def run(tmp_path, auth, fail2ban):
    (tmp_path / "auth.log").write_text("".join(line + "\n" for line in auth), encoding="utf-8")
    (tmp_path / "fail2ban.log").write_text("".join(line + "\n" for line in fail2ban), encoding="utf-8")
    return subprocess.run(
        [sys.executable, str(ROOT / "figures.py"), "auth.log", "fail2ban.log", "out.json"],
        cwd=tmp_path, capture_output=True, text=True,
    )


def figures(tmp_path, auth, fail2ban):
    result = run(tmp_path, auth, fail2ban)
    assert result.returncode == 0, result.stderr
    return json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))


def assert_refused(tmp_path, result, message):
    assert result.returncode == 1
    assert message in result.stderr
    assert not (tmp_path / "out.json").exists()


def test_attempts_are_counted_by_kind_and_ending(tmp_path):
    auth = [
        invalid(START, "203.0.113.1", ""),
        real(START, "203.0.113.1"),
        real(START, "203.0.113.2", "Disconnected from"),
        real(START, "203.0.113.2", "Disconnecting", "backup"),
    ]
    attempts = figures(tmp_path, auth, [found(START, "203.0.113.1")])["attempts"]
    assert (attempts["total"], attempts["unknown_username"], attempts["real_username"]) == (4, 1, 3)
    assert (attempts["empty_username"], attempts["real_username_root"]) == (1, 2)
    assert attempts["real_username_endings"] == {
        "Connection closed by": 1, "Disconnected from": 1, "Disconnecting": 1,
    }


def test_fail2ban_is_matched_to_the_attackers(tmp_path):
    auth = [invalid(START, "203.0.113.1"), real(START, "203.0.113.2"), real(START, "203.0.113.2", "Disconnected from")]
    # .9 never attacked in this auth.log, so its ban counts as a ban but not as a banned attacker.
    log = [found(START, "203.0.113.1"), *[found(START, "203.0.113.9")] * 4, ban(START, "203.0.113.1"), ban(START, "203.0.113.1", "Unban"), ban(START, "203.0.113.9")]
    fail2ban = figures(tmp_path, auth, log)["fail2ban"]
    assert fail2ban["bans"] == 2
    assert fail2ban["attackers_banned"] == 1
    assert fail2ban["attackers_never_seen"] == 1
    assert fail2ban["attackers_peaking_one_under_the_limit"] == 0


def test_most_in_10_minutes_slides_and_leaves_out_the_exact_edge(tmp_path):
    minutes = [0, 9, 10, 18, 40]
    log = [found(START + timedelta(minutes=m), "203.0.113.1") for m in minutes]
    rows = figures(tmp_path, [invalid(START, "203.0.113.1")], log)["fail2ban"]["addresses"]
    # 9, 10 and 18 share a window. 0 and 10 are exactly 10 minutes apart and do not.
    assert rows[0]["most_in_10_minutes"] == 3


def test_median_gap_is_between_attempts(tmp_path):
    auth = [invalid(START + timedelta(minutes=m), "203.0.113.1") for m in (0, 10, 40, 80)]
    rows = figures(tmp_path, auth, [found(START, "203.0.113.1")])["fail2ban"]["addresses"]
    assert rows[0]["median_minutes_between_attempts"] == 30


def slow_attack(ip, attempts, hours):
    return [invalid(START + timedelta(hours=n % hours, minutes=n), ip) for n in range(attempts)]


def test_slow_brute_force_needs_20_attempts_over_6_hours(tmp_path):
    auth = slow_attack("203.0.113.1", 20, 6) + slow_attack("203.0.113.2", 19, 6) + slow_attack("203.0.113.3", 20, 5)
    detection = figures(tmp_path, auth, [found(START, "203.0.113.1")])["detections"]["slow_brute_force"]
    assert [row["address"] for row in detection["rows"]] == ["203.0.113.1"]
    assert (detection["address_days"], detection["addresses"], detection["addresses_banned"]) == (1, 1, 0)


def test_login_after_attacks_shows_the_address_on_screen_and_only_a_count_in_the_file(tmp_path):
    auth = (ROOT / "test-logs" / "breakin.log").read_text().splitlines()
    result = run(tmp_path, auth, [found(datetime(2026, 12, 18, 2, 5), "203.0.113.50")])
    assert result.returncode == 0, result.stderr
    assert "203.0.113.50" in result.stdout
    assert "198.51.100.7" not in result.stdout
    written = (tmp_path / "out.json").read_text(encoding="utf-8")
    assert json.loads(written)["detections"]["login_after_attacks"]["addresses"] == 1


def test_an_address_or_username_that_logged_in_is_never_written(tmp_path):
    auth = slow_attack("203.0.113.50", 20, 6)
    auth += [real(START, "203.0.113.50", username="deploy"), invalid(START, "203.0.113.60", "deploy")]
    auth += [login(START + timedelta(days=1), "203.0.113.50", method="keyboard-interactive/pam")]
    log = [found(START, "203.0.113.50"), ban(START, "203.0.113.50")]
    result = run(tmp_path, auth, log)
    assert result.returncode == 0, result.stderr
    written = (tmp_path / "out.json").read_text(encoding="utf-8")
    assert "203.0.113.50" not in written
    assert "deploy" not in written
    assert "203.0.113.60" in written
    assert json.loads(written)["detections"]["slow_brute_force"]["addresses"] == 1


def test_logins_are_counted_by_method_and_root_logins_are_noted(tmp_path):
    auth = [
        invalid(START, "203.0.113.1"),
        login(START, "203.0.113.50"),
        login(START, "203.0.113.50", method="password"),
        login(START, "203.0.113.50", "root", "keyboard-interactive/pam"),
    ]
    logins = figures(tmp_path, auth, [found(START, "203.0.113.1")])["logins"]
    assert (logins["with_key"], logins["with_password"], logins["with_other_method"]) == (1, 1, 1)
    assert logins["as_root"] == 1


def test_a_login_line_that_cannot_be_read_stops_the_run(tmp_path):
    cut_short = f"{START.isoformat()}+00:00 server sshd[1]: Accepted publickey for deploy"
    odd_start = "2026-12-13 07:00:00 server sshd[1]: Accepted publickey for deploy from 203.0.113.50 port 1 ssh2"
    no_process_number = odd_start.replace("sshd[1]", "sshd")
    for line in (cut_short, odd_start, no_process_number):
        result = run(tmp_path, [invalid(START, "203.0.113.1"), line], [found(START, "203.0.113.1")])
        assert_refused(tmp_path, result, "login line")


def test_lines_that_only_look_like_a_login_do_not_stop_the_run(tmp_path):
    auth = [
        invalid(START, "203.0.113.1", "x sshd[1]: Accepted publickey for y"),
        f"{START.isoformat()}+00:00 server sudo: deploy : COMMAND=/usr/bin/grep sshd: Accepted auth.log",
        f'{START.isoformat()}+00:00 server sshd[1]: Accepted certificate ID "deploy" (serial 1) signed by ED25519 CA',
    ]
    result = figures(tmp_path, auth, [found(START, "203.0.113.1")])
    assert result["attempts"]["total"] == 1
    assert result["logs"]["sshd_lines_with_no_pattern"] == 0


def test_attempts_with_no_year_leave_the_detections_unchecked(tmp_path):
    auth = [invalid(START, "203.0.113.1"), "Dec 13 07:00:00 server sshd[1]: Invalid user admin from 203.0.113.1 port 1"]
    result = figures(tmp_path, auth, [found(START, "203.0.113.1")])
    assert result["attempts"]["total"] == 2
    assert result["attempts"]["without_full_date"] == 1
    assert result["detections"] == {"slow_brute_force": None, "login_after_attacks": None}


def test_hours_carry_the_days_they_cover(tmp_path):
    auth = [invalid(START + timedelta(hours=h), "203.0.113.1") for h in (1, 25, 30)]
    hours = {row["hour"]: row for row in figures(tmp_path, auth, [found(START + timedelta(hours=8), "203.0.113.1")])["attempts_by_hour"]}
    assert len(hours) == 24
    assert (hours[1]["attempts"], hours[1]["days_covered"], hours[1]["per_day"]) == (2, 2, 1.0)
    assert (hours[0]["attempts"], hours[0]["days_covered"]) == (0, 1)
    assert hours[7]["days_covered"] == 1


def test_an_undated_attempt_leaves_the_daily_average_blank(tmp_path):
    auth = [invalid(START, "203.0.113.1"), "Dec 12 00:00:00 server sshd[1]: Invalid user admin from 203.0.113.1 port 1"]
    midnight = figures(tmp_path, auth, [found(START, "203.0.113.1")])["attempts_by_hour"][0]
    assert (midnight["attempts"], midnight["per_day"]) == (2, None)


def test_a_log_with_its_days_out_of_order_still_gives_its_full_range(tmp_path):
    auth = [invalid(START + timedelta(days=1), "203.0.113.1"), invalid(START, "203.0.113.1")]
    result = figures(tmp_path, auth, [found(START, "203.0.113.1")])
    assert result["logs"]["auth_first"] == "2026-12-13 00:00:00"
    assert result["attempts_by_hour"][0]["days_covered"] == 2


def test_logs_that_cannot_give_figures_are_refused(tmp_path):
    auth, log = [invalid(START, "203.0.113.1")], [found(START, "203.0.113.1")]
    assert_refused(tmp_path, run(tmp_path, ["not a log"], log), "No sshd lines")
    started = "2026-12-13 00:00:00,000 fail2ban.server         [9]: INFO    Starting Fail2ban"
    for lines in (["not a log"], [started]):
        assert_refused(tmp_path, run(tmp_path, auth, lines), "fail2ban saw no sshd attempts")
    undated = ["Dec 13 00:00:00 server sshd[1]: Invalid user admin from 203.0.113.1 port 1"]
    assert_refused(tmp_path, run(tmp_path, undated, log), "no full dates")
    later = [found(START + timedelta(days=30), "203.0.113.1")]
    assert_refused(tmp_path, run(tmp_path, auth, later), "do not cover the same days")


def test_the_name_in_a_certificate_login_is_hidden_whatever_its_id_says(tmp_path):
    certificate = login(START, "203.0.113.50") + ": ED25519-CERT SHA256:x ID joe from laptop port (serial 1) CA"
    auth = [invalid(START, "203.0.113.50", "deploy"), certificate]
    figures(tmp_path, auth, [found(START, "203.0.113.50")])
    written = (tmp_path / "out.json").read_text(encoding="utf-8")
    assert "203.0.113.50" not in written
    assert "deploy" not in written


def test_a_time_with_a_space_is_not_read_as_midnight(tmp_path):
    auth = ["2026-12-13 07:00:00 server sshd[1]: Invalid user admin from 203.0.113.1 port 1"]
    assert_refused(tmp_path, run(tmp_path, auth, [found(START, "203.0.113.1")]), "no full dates")


def test_lines_with_no_pattern_are_counted_on_screen(tmp_path):
    auth = [invalid(START, "203.0.113.1"), f"{START.isoformat()}+00:00 server sshd[1]: Something new"]
    assert "1 sshd lines fit no pattern" in run(tmp_path, auth, [found(START, "203.0.113.1")]).stdout


def test_a_fail2ban_log_that_covers_more_than_the_week_is_refused(tmp_path):
    log = [found(START + timedelta(days=day), "203.0.113.1") for day in (-7, 0, 7)]
    assert_refused(tmp_path, run(tmp_path, [invalid(START, "203.0.113.1")], log), "do not cover the same days")


def test_a_fail2ban_log_that_covers_part_of_the_week_is_refused(tmp_path):
    auth = [invalid(START, "203.0.113.1"), invalid(START + timedelta(days=6), "203.0.113.1")]
    for day in (0, 6):
        result = run(tmp_path, auth, [found(START + timedelta(days=day), "203.0.113.1")])
        assert_refused(tmp_path, result, "do not cover the same days")


def test_a_missing_log_or_argument_is_refused(tmp_path):
    for arguments, message in (([], "Name both logs"), (["nope.log", "nope.log"], "No log file at nope.log")):
        result = subprocess.run([sys.executable, str(ROOT / "figures.py"), *arguments], cwd=tmp_path, capture_output=True, text=True)
        assert result.returncode == 1
        assert message in result.stderr
