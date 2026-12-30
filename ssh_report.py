import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import NamedTuple

# Every pattern is matched on sshd's own words straight after the time, host
# and process name. An attacker picks the username, so a phrase found further
# along the line could be one they typed. The time is either ISO (current
# Ubuntu) or "Dec 13 07:00:00" (Ubuntu 22.04 and older).
SSHD = r"(?:\S+|\w{3} +\d+ \d\d:\d\d:\d\d) \S+ sshd\S*: "

# The two kinds of attack line, with brackets around the parts to keep.
INVALID_USER = re.compile(SSHD + r"(Invalid user) (.*) from (\S+) port")
# sshd ends a real-username attempt with one of four phrases, depending on
# how the connection ended. "Disconnecting" means it hit the try limit.
REAL_USER_NO_KEY = re.compile(
    SSHD + r"(Connection closed by|Disconnected from|Connection reset by|Disconnecting) "
    r"authenticating user (\S+) (\S+) port"
)

# Every kind of login, for the list of who got in. sshd logs
# "Accepted key" and "Accepted certificate" as steps on the way to one.
LOGIN = re.compile(SSHD + r"Accepted (?!key |certificate )")
LOGIN_DETAILS = re.compile(SSHD + r"Accepted (\S+) for (.*?) from (\S+) port(?: \d+ \S+: \S+ (SHA256:\S+))?")
LOGIN_KEY = re.compile(SSHD + r"Accepted publickey for ")
LOGIN_PASSWORD = re.compile(SSHD + r"Accepted password for ")
FAILED_PASSWORD = re.compile(SSHD + r"Failed password for ")
PENALTY = re.compile(SSHD + r"srclimit_penalise: ")

# Normal sshd lines the report knows about and does not count. Any other sshd
# line is listed at the end, so a kind of line the patterns above miss shows up
# instead of going quietly uncounted. The three endings that can also end a
# real-username attempt only count as normal without "authenticating user":
# with it, the line is an attack the pattern above failed to read.
KNOWN_NOT_COUNTED = re.compile(
    SSHD
    + r"(?:(?:Connection closed by |Connection reset by |Disconnected from )(?!authenticating user )"
    r"|Connection from |Received disconnect from |Timeout before authentication |(?:error: )?kex_exchange_identification: "
    r"|banner exchange: |Unable to negotiate |error: maximum authentication attempts exceeded "
    r"|Accepted key |Accepted certificate |Postponed publickey for |pam_unix\(sshd:session\): |Server listening on "
    r"|Received signal |User child is on pid |Starting session: |Close session: "
    r"|syslogin_perform_logout: |Disconnecting invalid user )"
)
ANY_SSHD = re.compile(SSHD + r"(.*)")
# A line from sshd whose start (timestamp and host) SSHD cannot read. It fits no
# pattern, so it is flagged. No word before the tag may end in a colon: that
# would be another program, such as "sudo:", quoting sshd.
SSHD_TAG = re.compile(r"(?:(?!\S*: )\S+ +){1,6}sshd[^\s:]*: ")
# The same for a login, so a caller hiding who logged in knows one was missed.
UNREAD_LOGIN = re.compile(SSHD_TAG.pattern + r"Accepted (?!key |certificate )")


EMPTY_USERNAME = "(empty)"


class Attempt(NamedTuple):
    time: datetime | None  # as logged, or None when the line has no full date
    hour: str | None
    ip: str
    username: str
    ending: str  # sshd's words: "Invalid user" or one of the four endings

    @property
    def unknown_username(self) -> bool:
        return self.ending == "Invalid user"


class Login(NamedTuple):
    time: datetime | None
    ip: str
    username: str
    method: str  # sshd's word, such as "publickey" or "password"
    key: str | None  # the key's fingerprint, when the line has one


@dataclass
class AuthLog:
    total: int = 0
    sshd_lines: int = 0
    first_time: datetime | None = None
    last_time: datetime | None = None
    attempts: list[Attempt] = field(default_factory=list)
    logins: list[Login] = field(default_factory=list)
    unread_logins: int = 0
    logged_in_key: int = 0
    logged_in_password: int = 0
    # Proof the defences worked
    failed_password: int = 0
    penalty_no_auth: int = 0
    penalty_too_slow: int = 0
    # sshd lines with no pattern, keyed by the first two words of the message
    unrecognised: Counter = field(default_factory=Counter)


def read_time(line: str) -> datetime | None:
    """The date and time a line starts with, as the server's clock showed it.

    fail2ban logs no timezone, so the offset is dropped here to keep both logs
    on the same clock. "Dec 13 07:00:00" has no year and gives None. So does a
    date with no "T" after it, which would otherwise be read as midnight.
    """
    if line[10:11] != "T":
        return None
    try:
        return datetime.fromisoformat(line.split(" ", 1)[0]).replace(tzinfo=None)
    except ValueError:
        return None


def read_hour(line: str) -> str | None:
    # ISO puts the hour after the "T"; "Dec  3 07:00:00" puts it at 7.
    if line[10:11] == "T":
        hour, colon = line[11:13], line[13:14]
    else:
        hour, colon = line[7:9], line[9:10]
    return hour if hour.isdigit() and hour < "24" and colon == ":" else None


def unread_shape(line: str) -> str | None:
    """A short label for an sshd line no pattern fits, or None for other lines."""
    match = ANY_SSHD.match(line)
    if not match:
        return "(start of line not read)" if SSHD_TAG.match(line) else None
    # Only the first two words are kept. A word holding a digit, or a colon or
    # dot before its end (an IPv4 or IPv6 address, a dotted host name), becomes
    # N, and sshd's "User <name> ..." lines hide the name. A plain word such as
    # "localhost" is still printed. Anything unprintable in these two words
    # becomes "?".
    words = match.group(1).split()[:2]
    if words[:1] == ["User"]:
        shape = "User (name hidden)"
    else:
        shape = " ".join("N" if re.search(r"\d|[:.].", word) else word for word in words)
    return "".join(c if c.isprintable() else "?" for c in shape)


def read_auth_log(path: Path) -> AuthLog:
    log = AuthLog()
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            log.total += 1
            time = read_time(line)
            if time:
                log.first_time = min(time, log.first_time or time)
                log.last_time = max(time, log.last_time or time)
            if ANY_SSHD.match(line):
                log.sshd_lines += 1
            elif SSHD_TAG.match(line):
                log.sshd_lines += 1
                if UNREAD_LOGIN.match(line):
                    log.unread_logins += 1

            if LOGIN.match(line):
                details = LOGIN_DETAILS.match(line)
                if details:
                    log.logins.append(Login(time, details[3], details[2], details[1], details[4]))
                else:
                    log.unread_logins += 1

            attack = INVALID_USER.match(line) or REAL_USER_NO_KEY.match(line)
            if attack:
                ending, username, ip = attack.groups()
                log.attempts.append(Attempt(time, read_hour(line), ip, username or EMPTY_USERNAME, ending))
            elif LOGIN_KEY.match(line):
                log.logged_in_key += 1
            elif LOGIN_PASSWORD.match(line):
                log.logged_in_password += 1
            elif FAILED_PASSWORD.match(line):
                log.failed_password += 1
            elif PENALTY.match(line):
                if "without attempting authentication" in line:
                    log.penalty_no_auth += 1
                elif "LoginGraceTime" in line:
                    log.penalty_too_slow += 1
                else:
                    log.unrecognised["srclimit_penalise: (other)"] += 1
            elif not KNOWN_NOT_COUNTED.match(line):
                shape = unread_shape(line)
                if shape is not None:
                    log.unrecognised[shape] += 1
    return log


def print_report(name: str, log: AuthLog) -> None:
    invalid_user = sum(attempt.unknown_username for attempt in log.attempts)
    ips = Counter(attempt.ip for attempt in log.attempts)
    usernames = Counter(attempt.username for attempt in log.attempts)
    hours = Counter(attempt.hour for attempt in log.attempts if attempt.hour)

    print(f"Log file:                       {name}")
    print(f"Total lines:                    {log.total}")
    print()
    print("Attacks")
    print(f"  Unknown username tried:       {invalid_user}")
    print(f"  Real username, no key:        {len(log.attempts) - invalid_user}")
    print(f"  Different attacking IPs:      {len(ips)}")
    print(f"  Attack lines with a bad time: {len(log.attempts) - sum(hours.values())}")
    print()
    print("Logins")
    print(f"  With a key:                   {log.logged_in_key}")
    print(f"  With a password:              {log.logged_in_password}")
    print()
    print("Defences")
    print(f"  Password guesses that failed: {log.failed_password}  (0 means passwords are switched off)")
    print(f"  Slowed for not logging in:    {log.penalty_no_auth}")
    print(f"  Slowed for taking too long:   {log.penalty_too_slow}")
    print()
    print("Top 10 attacking IPs")
    for ip, count in ips.most_common(10):
        print(f"  {count:>5}  {ip}")
    print()
    print("Top 10 usernames tried")
    for username, count in usernames.most_common(10):
        print(f"  {count:>5}  {username}")
    print()
    print("Attacks by hour of the day (UTC)")
    if hours:
        busiest = max(hours.values())
        for hour in sorted(hours):
            count = hours[hour]
            bar = "#" * round(count / busiest * 40)
            print(f"  {hour}:00  {count:>5}  {bar}")
    else:
        print("  No attacks with a readable time.")
    print()
    print("sshd lines with no pattern in this report")
    if log.unrecognised:
        for shape, count in log.unrecognised.most_common(10):
            print(f"  {count:>5}  {shape}")
        if len(log.unrecognised) > 10:
            print(f"  and {len(log.unrecognised) - 10} more kinds")
        print(f"  {sum(log.unrecognised.values())} lines in all. Check them before trusting the totals.")
    elif log.total and not log.sshd_lines:
        print("  No sshd lines in this file at all. Check it is an auth.log and not compressed.")
    else:
        print("  None. Every sshd line is one the report knows.")


def main() -> None:
    # Broken bytes in a username are read as the Unicode replacement mark.
    # Windows cannot write that mark to a file or a pipe, so print "?" instead
    # of crashing.
    sys.stdout.reconfigure(errors="replace")

    # Read the log named on the command line, or auth.log next to this script.
    if len(sys.argv) > 1:
        path = Path(sys.argv[1])
    else:
        path = Path(__file__).parent / "auth.log"

    if not path.is_file():
        print(f"No log file at {path}")
        sys.exit(1)

    print_report(path.name, read_auth_log(path))


if __name__ == "__main__":
    main()
