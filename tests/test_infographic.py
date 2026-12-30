import copy
import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from infographic import SPLUNK_CHECKED, THEMES, date_range, draw, why_not  # noqa: E402

FIGURES = json.loads((ROOT / "figures.json").read_text(encoding="utf-8"))


def changed(**sections):
    figures = copy.deepcopy(FIGURES)
    for section, values in sections.items():
        figures[section].update(values)
    return figures


def words(figures):
    """All the text in the light infographic, in one line."""
    root = ET.fromstring(draw(figures, THEMES["light"]))
    return " ".join(" ".join(root.itertext()).split())


@pytest.mark.parametrize("theme", THEMES)
def test_the_published_infographics_match_the_figures_file(theme):
    published = (ROOT / "images" / f"infographic-{theme}.svg").read_text(encoding="utf-8")
    assert draw(FIGURES, THEMES[theme]) == published, "Run python infographic.py and commit the images."


@pytest.mark.parametrize("section, values", [
    ("logins", {"addresses_that_also_attacked": 1}),
    ("logins", {"with_password": 1}),
    ("logins", {"failed_passwords": 1}),
    ("logins", {"with_other_method": 1}),
    ("logins", {"as_root": 1}),
    ("detections", {"slow_brute_force": None}),
])
def test_nothing_is_drawn_when_the_figures_do_not_support_the_headline(tmp_path, section, values):
    figures = changed(**{section: values})
    assert why_not(figures)
    (tmp_path / "figures.json").write_text(json.dumps(figures), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, str(ROOT / "infographic.py"), "figures.json", "out"],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert result.returncode == 1
    assert why_not(figures) in result.stderr
    assert not (tmp_path / "out").exists()


def test_nothing_is_drawn_when_no_attempt_has_a_readable_hour():
    figures = changed()
    for row in figures["attempts_by_hour"]:
        row["attempts"] = 0
    assert why_not(figures)


def test_the_splunk_claim_is_only_made_for_the_totals_that_were_checked():
    checked = changed(
        attempts={
            "total": SPLUNK_CHECKED["attempts"],
            "unknown_username": SPLUNK_CHECKED["unknown_username"],
            "real_username": SPLUNK_CHECKED["real_username"],
        },
        attackers={"addresses": SPLUNK_CHECKED["addresses"]},
        fail2ban={"attackers_banned": SPLUNK_CHECKED["banned"]},
    )
    assert "Splunk matches the totals here exactly" in words(checked)
    checked["attempts"]["total"] += 1
    assert "Splunk" not in words(checked)


def test_numbers_come_from_the_figures_file():
    penalties = {"no_login_attempt": 5000, "over_login_grace_time": 552}
    text = words(changed(fail2ban={"attackers_never_seen": 98765}, penalties=penalties))
    assert "98,765 attacking addresses it never saw" in text
    assert "5,552 slow-downs: 5,000 for not logging in, 552 for taking too long" in text


def test_slow_attackers_were_seen_and_never_reached_the_limit():
    row = {"attempts": 900, "bans": 0, "median_minutes_between_attempts": 1.0}
    rows = [
        {**row, "address": "203.0.113.1", "seen": 0, "most_in_10_minutes": 0},
        {**row, "address": "203.0.113.2", "seen": 900, "most_in_10_minutes": 5},
        {**row, "address": "203.0.113.4", "seen": 850, "most_in_10_minutes": 4, "bans": 1},
        {**row, "address": "203.0.113.3", "seen": 800, "most_in_10_minutes": 4},
    ]
    text = words(changed(fail2ban={"addresses": rows}))
    assert "203.0.113.3" in text
    assert "203.0.113.1" not in text
    assert "203.0.113.2" not in text
    assert "203.0.113.4" not in text
    assert "Slow attackers" not in words(changed(fail2ban={"addresses": rows[:2]}))


@pytest.mark.parametrize("first, last, expected", [
    ("2026-12-13 00:04:42", "2026-12-19 10:24:59", "13 to 19 December 2026"),
    ("2026-12-28 00:00:00", "2027-01-03 00:00:00", "28 December 2026 to 3 January 2027"),
    ("2026-11-29 00:00:00", "2026-12-06 00:00:00", "29 November to 6 December 2026"),
    ("2026-12-13 00:00:00", "2026-12-13 23:00:00", "13 December 2026"),
])
def test_the_dates_read_naturally(first, last, expected):
    assert date_range({"logs": {"auth_first": first, "auth_last": last}}) == expected


@pytest.mark.parametrize("arguments, message", [
    (["nope.json"], "No figures at nope.json"),
    (["broken.json"], "broken.json is not a figures file"),
    (["a", "b", "c"], "python infographic.py"),
])
def test_bad_input_gets_a_plain_message(tmp_path, arguments, message):
    (tmp_path / "broken.json").write_text("{", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, str(ROOT / "infographic.py"), *arguments], cwd=tmp_path, capture_output=True, text=True,
    )
    assert result.returncode == 1
    assert message in result.stderr
    assert "Traceback" not in result.stderr


def test_a_username_cannot_break_the_drawing():
    names = [{"username": name, "attempts": 9} for name in ("<b>&", "\x1b[2J", "a-very-long-username", "(hidden: has logged in)")]
    figures = changed()
    figures["top_10_usernames"] = names
    text = words(figures)
    assert "<b>&" in text
    assert "?[2J" in text
    assert "a-very-long-username" not in text
    assert "(hidden)" in text
