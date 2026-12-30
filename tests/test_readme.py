"""Every number in README.md must match figures.json or be listed here as not a log figure.

Only numbers in digits are looked for. Code, log samples and link targets are skipped.
"""
import copy
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from figures import FAIL2BAN_LIMIT, FAIL2BAN_WINDOW, LOGIN_ATTACKS, SLOW_ATTEMPTS, SLOW_HOURS  # noqa: E402
from infographic import FIRST_COUNT, SPLUNK_CHECKED, date_range, slow_attackers, splunk_agrees  # noqa: E402

README = (ROOT / "README.md").read_text(encoding="utf-8")
FIGURES = json.loads((ROOT / "figures.json").read_text(encoding="utf-8"))


def from_figures(figures):
    """The README's phrases, with their numbers taken from the figures file."""
    logs, attempts, attackers = figures["logs"], figures["attempts"], figures["attackers"]
    fail2ban, penalties = figures["fail2ban"], figures["penalties"]
    slow = figures["detections"]["slow_brute_force"]
    slowest = slow_attackers(figures)[:3]
    most_banned = max(fail2ban["addresses"], key=lambda row: row["bans"])
    hours = figures["attempts_by_hour"]
    busiest = max(hours, key=lambda row: row["attempts"])
    quietest = min(hours, key=lambda row: row["attempts"])
    total, addresses = attempts["total"], attackers["addresses"]
    top, names = attackers["top_10"][0], attackers["most_usernames"]
    phrases = [
        date_range(figures),
        f"{total:,} SSH attempts from {addresses} addresses",
        f"{total:,} attempts from {addresses} addresses in a week",
        f"{attempts['unknown_username']:,} used a username that does not exist",
        f"{attempts['real_username']:,} used a real one",
        f"{attempts['real_username_root']:,} of those were root",
        f"{attempts['real_username_root']:,} root attempts, all refused",
        f"{attempts['real_username_endings']['Disconnecting']} connections cut off at the limit",
        f"missed {total - FIRST_COUNT['attempts']} real-username attempts",
        f"({logs['auth_lines']:,} lines)",
        f"it flags {logs['sshd_lines_with_no_pattern']} lines",
        f"banned {fail2ban['attackers_banned']} of the {addresses} addresses",
        f"{fail2ban['bans']} bans covering {fail2ban['attackers_banned']} addresses",
        f"never saw {fail2ban['attackers_never_seen']} addresses",
        f"The right number is {fail2ban['attackers_never_seen']}",
        f"{sum(penalties.values()):,} times: {penalties['no_login_attempt']:,} for connecting",
        f"{penalties['over_login_grace_time']} were for taking longer",
        f"{busiest['hour']:02d}:00 UTC with {busiest['attempts']} attempts",
        f"{quietest['hour']:02d}:00 with {quietest['attempts']}",
        f"about {int(busiest['per_day'] + 0.5)} against {int(quietest['per_day'] + 0.5)}",
        f"The top 10 of {addresses} addresses made {attackers['top_10_attempts']:,} attempts",
        f"The busiest, {top['address']}, made {top['attempts']},",
        f"{names['address']} tried {names['usernames_tried']} different usernames",
        f"{most_banned['address']} was banned {most_banned['bans']} times",
        f"{slowest[0]['address']} kept coming back all week, with a median gap of "
        f"{slowest[0]['median_minutes_between_attempts']:.0f} minutes",
        f"{slow['address_days']} address-days across {slow['addresses']} addresses",
        f"{SLOW_ATTEMPTS} or more attempts from one address in a day, over {SLOW_HOURS} or more different hours",
        f"{LOGIN_ATTACKS} or more attacks from one address",
        f"after {FAIL2BAN_LIMIT} failures in {FAIL2BAN_WINDOW.seconds // 60} minutes",
    ]
    return phrases + [
        f"| {row['address']} | {row['seen']} | {row['most_in_10_minutes']} | {row['bans']} |" for row in slowest
    ]


# Numbers that do not come from the logs: settings, versions, advice, history
# and what was on screen when Splunk was checked.
NOT_LOG_FIGURES = [
    f"my first count: {FIRST_COUNT['attempts']:,} attempts from {FIRST_COUNT['addresses']} addresses",
    f"{SPLUNK_CHECKED['attempts']:,} total attempts, {SPLUNK_CHECKED['unknown_username']:,} unknown username, "
    f"{SPLUNK_CHECKED['real_username']:,} real username, {SPLUNK_CHECKED['addresses']} attacking addresses, "
    f"{SPLUNK_CHECKED['banned']} banned",
    "I had written that fail2ban never saw 265 addresses",
    "open to the internet on port 22",
    "the copy I took on 19 December",
    "the early hours of 20 December, so it holds 7,858 attempts",
    "Bans an address for 10 minutes",
    "each address's busiest 10-minute window",
    "the most attempts each address made in any 10-minute window",
    "the 10-minute windows and both detections",
    "| Most in 10 minutes |",
    "120-second login grace time",
    "from 120 seconds to 30",
    "such as 20 failures in a day",
    "Python 3 (",
    "Python 3.11 or newer",
    "Stages 1 to 5 of 6 are done",
    *(f"Stage {number}" for number in range(1, 7)),
]


def prose(text):
    """The README without code, link targets, image sizes, list numbers and ATT&CK ids."""
    text = re.sub(r"(?ms)^ *```.*?^ *```$", "", text)
    text = re.sub(r"`[^`\n]*`", "", text)
    text = re.sub(r"\]\([^)]*\)", "]", text)
    text = re.sub(r'\b(?:src|srcset|media|width)="[^"]*"', "", text)
    text = re.sub(r"(?m)^\d+\. ", "", text)
    return re.sub(r"\bT\d{4}\b", "", text)


def problems(text, figures):
    """Phrases the README should hold and does not, then numbers nothing accounts for."""
    text = prose(text)
    phrases = sorted(from_figures(figures) + NOT_LOG_FIGURES, key=len, reverse=True)
    missing = [phrase for phrase in phrases if phrase not in text]
    for phrase in phrases:
        text = text.replace(phrase, " ")
    text = text.replace("fail2ban", "fail-to-ban")
    unlisted = [line.strip() for line in text.splitlines() if re.search(r"\d", line)]
    return missing, unlisted


def test_every_number_in_the_readme_is_accounted_for():
    missing, unlisted = problems(README, FIGURES)
    assert not missing, "README.md does not say what figures.json says"
    assert not unlisted, "These lines hold a number that no phrase in this file covers"


def test_numbers_written_as_words_still_hold():
    text = prose(README)
    assert "Nineteen are protocol errors" in text and "One is a failed key login" in text
    assert FIGURES["logs"]["sshd_lines_with_no_pattern"] == 19 + 1
    assert "a quarter of the week" in text
    assert round(FIGURES["attackers"]["top_10_percent"]) == 25
    assert "in four different ways" in text
    assert len(FIGURES["attempts"]["real_username_endings"]) == 4
    assert "none ever banned by fail2ban" in text
    assert FIGURES["detections"]["slow_brute_force"]["addresses_banned"] == 0
    assert "Every login was one of mine, with a key." in text
    logins = FIGURES["logins"]
    assert (logins["addresses"], logins["with_password"], logins["with_other_method"]) == (1, 0, 0)
    assert "Nothing on my real log" in text
    assert FIGURES["detections"]["login_after_attacks"]["addresses"] == 0


def test_the_detection_shown_uses_the_same_limits_as_the_script():
    assert f"attempts >= {SLOW_ATTEMPTS} AND active_hours >= {SLOW_HOURS}\n" in README


def test_the_readme_may_say_splunk_agrees():
    assert splunk_agrees(FIGURES)


def test_a_wrong_number_a_new_number_and_a_stale_figure_are_all_caught():
    never_seen = f"never saw {FIGURES['fail2ban']['attackers_never_seen']} addresses"
    assert never_seen in README
    assert problems(README.replace(never_seen, "never saw 265 addresses"), FIGURES)[0]
    assert problems(README + "\nfail2ban never saw 265 addresses.\n", FIGURES)[1]
    assert problems(README + "\nAnother 77 attempts.\n", FIGURES)[1] == ["Another 77 attempts."]
    newer = copy.deepcopy(FIGURES)
    newer["fail2ban"]["bans"] += 1
    assert problems(README, newer)[0]
