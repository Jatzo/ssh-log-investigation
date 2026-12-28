"""Work out the log figures in README.md and REPORT.md and write them to one file.

    python figures.py auth.log fail2ban.log [figures.json]

The rules are the ones in splunk/searches.spl, so the two can be compared. One is
wider: login after attacks counts every kind of login, not only keys and passwords.
REPORT.md lists the figures that are not in the file.
"""
import json
import re
import statistics
import sys
from collections import Counter, defaultdict, deque
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple, NoReturn

from ssh_report import EMPTY_USERNAME, Attempt, AuthLog, read_auth_log

FAIL2BAN_LINE = re.compile(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d{3} fail2ban\.")
FAIL2BAN_ACTION = re.compile(FAIL2BAN_LINE.pattern + r"\w+\s+\[\d+\]:\s+\w+\s+\[sshd\] (Found|Ban) (\S+)")

# fail2ban's settings on my server: 5 failures within 10 minutes is a ban.
FAIL2BAN_WINDOW = timedelta(minutes=10)
FAIL2BAN_LIMIT = 5

# T1110: this many attempts in a day, spread over this many different hours.
SLOW_ATTEMPTS = 20
SLOW_HOURS = 6
# T1078: this many attacks from an address that then logs in.
LOGIN_ATTACKS = 5

HIDDEN = "(hidden: has logged in)"


class Fail2banLog(NamedTuple):
    total: int
    first_time: datetime
    last_time: datetime
    found: dict[str, list[datetime]]
    bans: Counter


def stop(message: str) -> NoReturn:
    print(message, file=sys.stderr)
    sys.exit(1)


def read_fail2ban_log(path: Path) -> Fail2banLog:
    total = 0
    times = []
    found = defaultdict(list)
    bans = Counter()
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            total += 1
            match = FAIL2BAN_LINE.match(line)
            if not match:
                continue
            time = datetime.fromisoformat(match[1])
            times.append(time)
            action = FAIL2BAN_ACTION.match(line)
            if action and action[2] == "Found":
                found[action[3]].append(time)
            elif action:
                bans[action[3]] += 1
    if not found:
        stop(f"In {path}, fail2ban saw no sshd attempts. Check it is a fail2ban.log and not compressed.")
    return Fail2banLog(total, min(times), max(times), found, bans)


def cover_same_days(first: datetime, last: datetime, other_first: datetime, other_last: datetime) -> bool:
    """Whether two logs can be matched. Up to a day's difference at each end is let through.

    A shorter fail2ban log makes attackers look unseen. A longer one adds bans
    from other weeks.
    """
    overlap = first <= other_last and other_first <= last
    return overlap and max(abs(other_first - first), abs(other_last - last)) <= timedelta(days=1)


def ranked(counts: Counter) -> list[tuple[str, int]]:
    """Highest first. Ties go in name order, so the file does not change between runs."""
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))


def most_in_window(times: list[datetime]) -> int:
    window = deque()
    most = 0
    for time in sorted(times):
        window.append(time)
        while time - window[0] >= FAIL2BAN_WINDOW:
            window.popleft()
        most = max(most, len(window))
    return most


def median_gap_minutes(times: list[datetime]) -> float | None:
    times = sorted(times)
    gaps = [(later - earlier).total_seconds() / 60 for earlier, later in zip(times, times[1:])]
    return round(statistics.median(gaps), 1) if gaps else None


def attempts_by_hour(log: AuthLog) -> list[dict[str, Any]]:
    """Attempts in each hour of the day, with how many days of the log reach that hour.

    An attempt with no full date may fall on a day that is not counted, so then
    the daily average is left out.
    """
    all_dated = all(attempt.time for attempt in log.attempts)
    counts = Counter(int(attempt.hour) for attempt in log.attempts if attempt.hour)
    days = Counter()
    hour = log.first_time.replace(minute=0, second=0, microsecond=0)
    while hour <= log.last_time:
        days[hour.hour] += 1
        hour += timedelta(hours=1)
    return [
        {
            "hour": hour,
            "attempts": counts[hour],
            "days_covered": days[hour],
            "per_day": round(counts[hour] / days[hour], 1) if days[hour] and all_dated else None,
        }
        for hour in range(24)
    ]


def slow_brute_force(attempts: list[Attempt], bans: Counter) -> dict[str, Any]:
    by_day: dict[tuple[str, date], list[Attempt]] = defaultdict(list)
    for attempt in attempts:
        by_day[attempt.ip, attempt.time.date()].append(attempt)
    rows = []
    for (ip, day), tries in by_day.items():
        active_hours = len({attempt.time.hour for attempt in tries})
        if len(tries) >= SLOW_ATTEMPTS and active_hours >= SLOW_HOURS:
            rows.append({
                "day": day.isoformat(),
                "address": ip,
                "attempts": len(tries),
                "active_hours": active_hours,
                "usernames_tried": len({attempt.username for attempt in tries}),
            })
    rows.sort(key=lambda row: (-row["attempts"], row["day"], row["address"]))
    flagged = {row["address"] for row in rows}
    return {
        "technique": "T1110",
        "address_days": len(rows),
        "addresses": len(flagged),
        "addresses_banned": len(flagged & bans.keys()),
        "rows": rows,
    }


def login_after_attacks(log: AuthLog) -> list[str]:
    """Addresses that attacked and later logged in, as search 11 finds them."""
    attacks = defaultdict(list)
    for attempt in log.attempts:
        attacks[attempt.ip].append(attempt.time)
    last_login = {}
    for login in log.logins:
        last_login[login.ip] = max(login.time, last_login.get(login.ip, login.time))
    return sorted(
        ip for ip, time in last_login.items()
        if len(attacks[ip]) >= LOGIN_ATTACKS and time > min(attacks[ip])
    )


def hide(value: Any, private: set[str]) -> Any:
    """Replace every private address or username, wherever it sits in the figures."""
    if isinstance(value, dict):
        return {key: hide(item, private) for key, item in value.items()}
    if isinstance(value, list):
        return [hide(item, private) for item in value]
    return HIDDEN if isinstance(value, str) and value in private else value


def as_text(time: datetime) -> str:
    return time.isoformat(sep=" ", timespec="seconds")


def work_out(log: AuthLog, fail2ban: Fail2banLog) -> tuple[dict[str, Any], list[str]]:
    """Return the figures and the addresses that logged in after attacking."""
    attempts = log.attempts
    unknown = sum(attempt.unknown_username for attempt in attempts)
    endings = Counter(attempt.ending for attempt in attempts if not attempt.unknown_username)
    by_ip = Counter(attempt.ip for attempt in attempts)
    names = defaultdict(set)
    times = defaultdict(list)
    for attempt in attempts:
        names[attempt.ip].add(attempt.username)
        if attempt.time:
            times[attempt.ip].append(attempt.time)
    top = ranked(by_ip)[:10]
    most_names = min(names, key=lambda ip: (-len(names[ip]), ip), default=None)

    seen = Counter({ip: len(found) for ip, found in fail2ban.found.items()})
    peaks = {ip: most_in_window(found) for ip, found in fail2ban.found.items()}
    # The busiest addresses by each measure. Only attackers get a row.
    busiest = {ip for counts in (by_ip, seen, fail2ban.bans) for ip, _ in ranked(counts)[:10]} & by_ip.keys()

    without_date = sum(attempt.time is None for attempt in attempts)
    logins_without_date = sum(login.time is None for login in log.logins)
    # A line with no full date could change either result, so neither is
    # reported as checked.
    checked = not without_date and not logins_without_date
    broke_in = login_after_attacks(log) if checked else []

    figures = {
        "logs": {
            "auth_lines": log.total,
            "auth_first": as_text(log.first_time),
            "auth_last": as_text(log.last_time),
            "fail2ban_lines": fail2ban.total,
            "fail2ban_first": as_text(fail2ban.first_time),
            "fail2ban_last": as_text(fail2ban.last_time),
            "sshd_lines_with_no_pattern": sum(log.unrecognised.values()),
        },
        "attempts": {
            "total": len(attempts),
            "unknown_username": unknown,
            "empty_username": sum(attempt.username == EMPTY_USERNAME for attempt in attempts),
            "real_username": len(attempts) - unknown,
            "real_username_root": sum(a.username == "root" and not a.unknown_username for a in attempts),
            "real_username_endings": dict(ranked(endings)),
            "without_full_date": without_date,
        },
        "attackers": {
            "addresses": len(by_ip),
            "top_10_attempts": sum(count for _, count in top),
            "top_10_percent": round(100 * sum(count for _, count in top) / len(attempts), 1) if attempts else None,
            "top_10": [{"address": ip, "attempts": count, "usernames_tried": len(names[ip])} for ip, count in top],
            "most_usernames": {"address": most_names, "usernames_tried": len(names[most_names])} if attempts else None,
        },
        "top_10_usernames": [
            {"username": name, "attempts": count}
            for name, count in ranked(Counter(attempt.username for attempt in attempts))[:10]
        ],
        "attempts_by_hour": attempts_by_hour(log),
        "logins": {
            "with_key": log.logged_in_key,
            "with_password": log.logged_in_password,
            "with_other_method": len(log.logins) - log.logged_in_key - log.logged_in_password,
            "as_root": sum(login.username == "root" for login in log.logins),
            "failed_passwords": log.failed_password,
            "addresses": len({login.ip for login in log.logins}),
            "usernames": len({login.username for login in log.logins}),
            "addresses_that_also_attacked": len({login.ip for login in log.logins} & by_ip.keys()),
        },
        "penalties": {
            "no_login_attempt": log.penalty_no_auth,
            "over_login_grace_time": log.penalty_too_slow,
        },
        "fail2ban": {
            "bans": sum(fail2ban.bans.values()),
            "attackers_banned": len(fail2ban.bans.keys() & by_ip.keys()),
            "attackers_never_seen": len(by_ip.keys() - seen.keys()),
            "attackers_peaking_one_under_the_limit": sum(peaks.get(ip) == FAIL2BAN_LIMIT - 1 for ip in by_ip),
            "addresses": [
                {
                    "address": ip,
                    "attempts": by_ip[ip],
                    "seen": seen[ip],
                    "most_in_10_minutes": peaks.get(ip, 0),
                    "bans": fail2ban.bans[ip],
                    "median_minutes_between_attempts": median_gap_minutes(times[ip]),
                }
                for ip in sorted(busiest, key=lambda ip: (-by_ip[ip], ip))
            ],
        },
        "detections": {
            "slow_brute_force": slow_brute_force(attempts, fail2ban.bans) if checked else None,
            "login_after_attacks": {"technique": "T1078", "addresses": len(broke_in)} if checked else None,
        },
    }
    # Anyone who has logged in may be the server's owner. Hiding them in the
    # finished figures covers every list at once.
    private = {login.ip for login in log.logins} | {login.username for login in log.logins}
    return hide(figures, private), broke_in


def main() -> None:
    if len(sys.argv) not in (3, 4):
        stop("Name both logs: python figures.py auth.log fail2ban.log [figures.json]")
    auth_path, fail2ban_path = Path(sys.argv[1]), Path(sys.argv[2])
    output = Path(sys.argv[3] if len(sys.argv) == 4 else "figures.json")
    for path in (auth_path, fail2ban_path):
        if not path.is_file():
            stop(f"No log file at {path}")

    log = read_auth_log(auth_path)
    if not log.sshd_lines:
        stop(f"No sshd lines in {auth_path}. Check it is an auth.log and not compressed.")
    if log.unread_logins:
        stop(
            f"{log.unread_logins} login line(s) could not be read, so the address and username "
            "to hide are not known. Nothing was written."
        )
    fail2ban = read_fail2ban_log(fail2ban_path)
    if not log.first_time:
        stop(f"{auth_path} has no full dates, so it cannot be matched to fail2ban's log.")
    if not cover_same_days(log.first_time, log.last_time, fail2ban.first_time, fail2ban.last_time):
        stop("The two logs do not cover the same days, so matching them would mislead. Nothing was written.")

    figures, broke_in = work_out(log, fail2ban)
    output.write_text(json.dumps(figures, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")

    attempts, bans = figures["attempts"], figures["fail2ban"]
    print(f"{attempts['total']} attempts from {figures['attackers']['addresses']} addresses")
    print(f"fail2ban banned {bans['attackers_banned']} of them and never saw {bans['attackers_never_seen']}")
    slow = figures["detections"]["slow_brute_force"]
    if slow is None:
        print("Detections not checked: some attempts or logins have no full date")
    else:
        print(f"T1110 slow brute force: {slow['address_days']} address-days, {slow['addresses']} addresses")
        print(f"T1078 login after attacks: {', '.join(broke_in) or 'none'}")
    unread = figures["logs"]["sshd_lines_with_no_pattern"]
    if unread:
        print(f"{unread} sshd lines fit no pattern. Run ssh_report.py to see them before trusting the totals.")
    print(f"Figures written to {output}")


if __name__ == "__main__":
    main()
