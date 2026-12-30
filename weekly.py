"""Fetch the week's logs, then write and open a private report on every week so far.

    python weekly.py server    fetch first ("server" is a Host in ~/.ssh/config)
    python weekly.py           rebuild the report from the logs already here

The report is weeks/report.html. It names the addresses that logged in, so like
the logs it never leaves this PC. Every warning is worked out again from the
saved logs on each run, so one that was not read comes back the next week.

weeks/known.txt lists the owner's own keys and addresses, one to a line:

    SHA256:abc...  laptop
    198.51.100.7   home

A login is only quiet when both its key and its address are on that list. A line
such as alice@203.0.113.1@2026-12-08T02:09:30 settles every login by that username
from that address up to that time. Each warning shows the line that settles it.
"""
import html
import json
import re
import sys
import webbrowser
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple

import collect
from figures import HIDDEN, stop
from infographic import FONT, THEMES, days
from ssh_report import AuthLog, Login, read_auth_log

KNOWN = "known.txt"
SETTLED = re.compile(r"(\S+)@(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)")
# Settles the login lines that could not be read in the week ending on that date.
UNREAD = re.compile(r"unread@\d{4}-\d\d-\d\d")
LAST_FETCH = "last-fetch.json"
REPORT = "report.html"
# The parts of figures.json this page shows.
SHOWN = {
    "attempts": ["total"],
    "attackers": ["addresses", "top_10"],
    "fail2ban": ["attackers_banned", "attackers_never_seen", "addresses"],
    "detections": ["slow_brute_force"],
    "top_10_usernames": [],
}
# The server starts new logs every seven days. One more day allows for a late run.
LONGEST_WAIT = timedelta(days=8)

CHECK_LOGINS = "Check these logins"
WHAT_TO_DO = (
    "If a login was you, add the key or address it names to weeks/known.txt. If it was not, take that key out "
    "of ~/.ssh/authorized_keys on the server now, then find out what it did. Once a login is dealt with, add its "
    "settling line to the same file. That line also settles earlier logins by the same username from the same "
    "address. It is the only way to settle a login as root or without a key."
)


@dataclass
class Week:
    first: date
    last: date
    log: AuthLog | None
    problem: str  # why there is no log to check, or empty
    figures: dict[str, Any] | None

    @property
    def dates(self) -> str:
        return days(self.first, self.last)


class Known(NamedTuple):
    entries: set[str]  # key fingerprints, addresses and "unread@" lines
    settled: dict[str, datetime]  # by username@address, the time up to which logins were dealt with


def load_figures(path: Path) -> dict[str, Any] | None:
    """A week's figures, or None if they are missing, damaged or from an older version of figures.py."""
    try:
        figures = json.loads(path.read_text(encoding="utf-8"))
        for section, keys in SHOWN.items():
            part = figures[section]
            for key in keys:
                part[key]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return figures


def load_weeks(folder: Path) -> list[Week]:
    """Every saved week, the oldest first."""
    weeks = []
    for path in collect.week_folders(folder):
        first, last = (date.fromisoformat(day) for day in collect.WEEK_NAME.fullmatch(path.name).groups())
        log, problem = None, ""
        try:
            log = read_auth_log(path / "auth.log")
        except FileNotFoundError:
            problem = (
                "auth.log is missing. Delete that week's folder and the next run fetches it again, "
                "if the server still has it."
            )
        except OSError as error:
            problem = f"auth.log could not be opened: {error}"
        if log and not log.sshd_lines:
            log, problem = None, "auth.log holds nothing from sshd. Check the server still logs SSH there."
        weeks.append(Week(first, last, log, problem, load_figures(path / "figures.json")))
    return weeks


def load_known(folder: Path) -> tuple[Known, list[str]]:
    """The owner's list, and what was wrong with it. A list that cannot be read counts as empty."""
    known = Known(set(), {})
    path = folder / KNOWN
    if not path.exists():
        return known, []
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeDecodeError):
        return known, [f"{KNOWN} could not be read, so every login is listed. Save it as UTF-8 text."]
    problems = []
    for line in lines:
        if not line.strip() or line.startswith("#"):
            continue
        entry = line.split()[0]
        settled = SETTLED.fullmatch(entry)
        if settled:
            try:
                until = datetime.fromisoformat(settled[2])
            except ValueError:
                problems.append(f"{KNOWN} has a line with a date that does not exist: {entry}")
                continue
            known.settled[settled[1]] = max(until, known.settled.get(settled[1], until))
        elif "@" in entry and not UNREAD.fullmatch(entry):
            problems.append(f"{KNOWN} has a settling line that is not written as shown in the warning: {entry}")
        else:
            known.entries.add(entry)
    return known, problems


def fetch(host: str, folder: Path) -> None:
    """Run the collector and keep what went wrong, so the report shows it until a fetch works."""
    try:
        problems = collect.collect(host, folder)
    except (collect.CollectError, OSError) as error:
        problems = [str(error)]
    (folder / LAST_FETCH).write_text(json.dumps(problems), encoding="utf-8")


def fetch_problems(folder: Path) -> list[str]:
    path = folder / LAST_FETCH
    if not path.exists():
        return []
    try:
        return [f"The last fetch had a problem. {problem}" for problem in json.loads(path.read_text(encoding="utf-8"))]
    except ValueError:
        return ["What happened on the last fetch could not be read. Run the fetch again."]


def why_unfamiliar(login: Login, known: Known) -> list[str]:
    """What is not known about a login, or nothing if it is the owner's or already dealt with."""
    settled = known.settled.get(f"{login.username}@{login.ip}")
    if settled and login.time and login.time.replace(microsecond=0) <= settled:
        return []
    reasons = []
    if login.username == "root":
        reasons.append("it was as root")
    if login.method != "publickey":
        reasons.append(f"it used {login.method} and not a key")
    elif login.key is None:
        reasons.append("the log does not say which key it used")
    elif login.key not in known.entries:
        reasons.append(f"the key {login.key} is not in {KNOWN}")
    if login.ip not in known.entries:
        reasons.append(f"the address {login.ip} is not in {KNOWN}")
    return reasons


def login_warnings(weeks: list[Week], known: Known) -> list[str]:
    attacks = Counter(attempt.ip for week in weeks if week.log for attempt in week.log.attempts)
    warnings = []
    for week in weeks:
        if not week.log:
            continue
        if week.log.unread_logins and f"unread@{week.last}" not in known.entries:
            warnings.append(
                f"{week.dates}: {week.log.unread_logins} login line(s) could not be read. "
                f"Look for \"Accepted\" in that week's auth.log. Settling line: unread@{week.last}"
            )
        unfamiliar = defaultdict(list)
        for login in week.log.logins:
            reasons = why_unfamiliar(login, known)
            if reasons:
                unfamiliar[login.ip, login.username, tuple(reasons)].append(login)
        for (ip, username, reasons), logins in unfamiliar.items():
            times = [login.time for login in logins if login.time]
            often = "once" if len(logins) == 1 else f"{len(logins)} times"
            first = f", first at {min(times):%H:%M} on {min(times).day} {min(times):%B}" if times else ""
            warning = f"{week.dates}: {username} logged in from {ip} {often}{first}. "
            warning += f"Not recognised because {' and '.join(reasons)}."
            if attacks[ip]:
                warning += f" That address also made {attacks[ip]:,} failed attempts."
            if times:
                warning += f" Settling line: {username}@{ip}@{max(times):%Y-%m-%dT%H:%M:%S}"
            warnings.append(warning)
    return warnings


def checked_dates(weeks: list[Week]) -> str:
    """The dates whose logins were checked, with any gap left out."""
    spans: list[tuple[date, date]] = []
    for week in weeks:
        if not week.log:
            continue
        if spans and week.first - spans[-1][1] <= timedelta(days=1):
            spans[-1] = (spans[-1][0], week.last)
        else:
            spans.append((week.first, week.last))
    return " and ".join(days(*span) for span in spans)


def limits(weeks: list[Week], folder: Path) -> list[str]:
    """What the logs cannot show, so a quiet page is not read as more than it is."""
    notes = [f"{gap} Those days were never checked." for gap in collect.gaps(folder).values()]
    notes += [f"There are no figures for {week.dates}." for week in weeks if not week.figures]
    notes.append("The server is still writing this week's log. It is fetched once the week is finished.")
    notes.append("Someone using a known key from a known address looks the same as the owner.")
    return notes


def text(value: object) -> str:
    """Safe to put in the page. Attackers choose the usernames in these logs."""
    return html.escape("".join(c if c.isprintable() else "?" for c in " ".join(str(value).split())))


def table(headings: list[str], rows: list[list[object]], caption: str) -> str:
    """A table whose first column is text and the rest are numbers."""
    head = "".join(f'<th scope="col">{text(heading)}</th>' for heading in headings)
    body = "".join(
        f'<tr><th scope="row">{text(row[0])}</th>'
        + "".join(f"<td>{f'{cell:,}' if isinstance(cell, int) else text(cell)}</td>" for cell in row[1:])
        + "</tr>"
        for row in rows
    )
    return (
        f'<div class="scroll"><table><caption>{text(caption)}</caption>'
        f"<thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"
    )


def bullets(items: list[str]) -> str:
    return "<ul>" + "".join(f"<li>{text(item)}</li>" for item in items) + "</ul>"


def every_week(weeks: list[Week]) -> str:
    rows = []
    for week in reversed(weeks):
        logins = len(week.log.logins) if week.log else "not known"
        if not week.figures:
            rows.append([week.dates, "no figures", "", "", "", "", logins])
            continue
        figures, slow = week.figures, week.figures["detections"]["slow_brute_force"]
        rows.append([
            week.dates, figures["attempts"]["total"], figures["attackers"]["addresses"],
            figures["fail2ban"]["attackers_banned"], figures["fail2ban"]["attackers_never_seen"],
            slow["addresses"] if slow else "not checked", logins,
        ])
    headings = ["Week", "Attempts", "Addresses", "Banned", "Never seen by fail2ban", "Slow attackers", "Logins"]
    return table(headings, rows, "Newest first")


def newest_week(week: Week) -> str:
    if not week.figures:
        return f"<p>There are no figures for {text(week.dates)}.</p>"
    fail2ban = {row["address"]: row for row in week.figures["fail2ban"]["addresses"]}
    attackers = []
    for row in week.figures["attackers"]["top_10"]:
        # figures.json hides every address that has logged in under one label,
        # so a hidden row cannot be matched to its bans.
        match = fail2ban.get(row["address"]) if row["address"] != HIDDEN else None
        seen = [match["seen"], match["bans"]] if match else ["hidden", "hidden"]
        attackers.append([row["address"], row["attempts"], row["usernames_tried"], *seen])
    usernames = [[row["username"], row["attempts"]] for row in week.figures["top_10_usernames"]]
    parts = [
        '<div class="pair">',
        table(["Address", "Attempts", "Usernames", "Seen by fail2ban", "Bans"], attackers, "Busiest addresses"),
        table(["Username", "Attempts"], usernames, "Usernames tried most"),
        "</div>",
    ]
    if week.log and week.log.unrecognised:
        kinds = [[kind, count] for kind, count in week.log.unrecognised.most_common(10)]
        parts.append(table(["Starts with", "Lines"], kinds, "Lines the scripts have no pattern for"))
    return "".join(parts)


def colours(theme: str) -> str:
    return " ".join(f"--{name}: {value};" for name, value in THEMES[theme].items())


STYLE = f"""
:root {{ color-scheme: light dark; {colours("light")} --font: {FONT}; }}
@media (prefers-color-scheme: dark) {{ :root {{ {colours("dark")} }} }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--surface); color: var(--ink); font: 16px/1.5 var(--font); }}
main {{ max-width: 1100px; margin: 0 auto; padding: 48px 24px 72px; }}
h1 {{ font-size: 38px; line-height: 1.15; margin: 4px 0 8px; overflow-wrap: break-word; }}
h2 {{ font-size: 23px; margin: 48px 0 8px; padding-top: 24px; border-top: 1px solid var(--rule); }}
p {{ margin: 0; max-width: 70ch; }}
.muted {{ color: var(--muted); }}
.check {{ margin-top: 28px; padding: 16px 20px; border: 2px solid var(--alert); border-radius: 8px; }}
.check p {{ margin-top: 12px; font-weight: 600; }}
.check h2 {{ color: var(--alert); margin: 0; padding: 0; border: 0; }}
ul {{ margin: 8px 0 0; padding-left: 20px; }}
li {{ margin: 6px 0; max-width: 80ch; overflow-wrap: anywhere; }}
.scroll {{ overflow-x: auto; }}
.pair {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 380px), 1fr)); gap: 0 48px; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 16px; font-variant-numeric: tabular-nums; }}
caption {{ text-align: left; font-weight: 600; padding-bottom: 6px; }}
th, td {{ padding: 7px 0 7px 16px; text-align: right; border-bottom: 1px solid var(--rule); font-weight: 400; }}
th:first-child {{ text-align: left; padding-left: 0; min-width: 8.5em; overflow-wrap: anywhere; }}
thead th {{ color: var(--muted); font-size: 14px; vertical-align: bottom; }}
"""


def build(folder: Path, today: date) -> tuple[str, list[str]]:
    """The page, and the things on it the owner has to look at."""
    weeks = load_weeks(folder)
    known, known_problems = load_known(folder)
    unfamiliar = login_warnings(weeks, known)
    unreadable = [
        f"{week.dates}: its logins were not checked. {week.problem}" for week in weeks if not week.log
    ]
    to_check = unfamiliar + known_problems + unreadable + fetch_problems(folder)
    if len(unreadable) == len(weeks):
        verdict = "Nothing checked"
        if not weeks:
            to_check.append("There are no logs here yet. Run python weekly.py server to fetch them.")
    elif unfamiliar:
        verdict = CHECK_LOGINS
    else:
        verdict = f"No unfamiliar logins, {checked_dates(weeks)}"
    if weeks and today - weeks[-1].last > LONGEST_WAIT:
        newest = weeks[-1].last
        to_check.append(
            f"No new week since {newest.day} {newest:%B %Y}. Check the server is still starting new logs each week."
        )

    parts = [
        '<p class="muted">Weekly report on my server\'s SSH log</p>',
        f"<h1>{text(verdict)}</h1>",
        f'<p class="muted">Written on {today.day} {today:%B %Y}.</p>',
    ]
    if to_check:
        advice = f"<p>{text(WHAT_TO_DO)}</p>" if verdict == CHECK_LOGINS else ""
        parts.append(f'<section class="check"><h2>To check</h2>{bullets(to_check)}{advice}</section>')
    if weeks:
        parts += [
            f"<h2>Every week</h2>{every_week(weeks)}",
            f"<h2>The newest week, {text(weeks[-1].dates)}</h2>{newest_week(weeks[-1])}",
            f"<h2>What this page cannot tell you</h2>{bullets(limits(weeks, folder))}",
        ]
    page = "\n".join([
        '<!DOCTYPE html>\n<html lang="en-GB">\n<head>\n<meta charset="utf-8">',
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{text(verdict)}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>",
        *parts,
        "</main>\n</body>\n</html>\n",
    ])
    return page, to_check


def main() -> None:
    if len(sys.argv) > 2:
        stop("Name one server, or none to rebuild the report: python weekly.py [server]")
    sys.stdout.reconfigure(errors="replace")
    folder = collect.WEEKS
    folder.mkdir(exist_ok=True)
    now = datetime.now()
    print(f"{now:%Y-%m-%d %H:%M} weekly report")
    if len(sys.argv) == 2:
        fetch(sys.argv[1], folder)
    page, to_check = build(folder, now.date())
    part = folder / f"{REPORT}.part"
    part.write_text(page, encoding="utf-8")
    report = part.replace(folder / REPORT)
    webbrowser.open(report.resolve().as_uri())
    print(f"Report written to {report}", flush=True)
    if to_check:
        stop("To check:\n" + "\n".join(to_check))


if __name__ == "__main__":
    main()
