import json
import sys
from datetime import date, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import collect  # noqa: E402
import weekly  # noqa: E402
from test_collect import FIRST, SECOND, auth_log, fail2ban_log  # noqa: E402

KEY = "SHA256:mine"
HOME = "198.51.100.7"
ATTACKER = "203.0.113.1"
TODAY = date(2026, 12, 21)
CLEAN = "No unfamiliar logins"
CHECK = "Check these logins"


def login(time, ip=HOME, key=KEY, username="alice", method="publickey"):
    end = f": ED25519 {key}" if key else ""
    return f"{time.isoformat()}+00:00 server sshd[1]: Accepted {method} for {username} from {ip} port 1 ssh2{end}\n".encode()


def save(weeks, start, extra=b"", figures=True, **options):
    folder = weeks / f"{start:%Y-%m-%d}_to_{start + timedelta(days=7):%Y-%m-%d}"
    folder.mkdir()
    (folder / "auth.log").write_bytes(auth_log(start, **options) + extra)
    (folder / "fail2ban.log").write_bytes(fail2ban_log(start, **options))
    if figures:
        collect.work_out(folder)
    return folder


class Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.text, self.style = [], [], False

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.style = tag == "style"

    def handle_data(self, data):
        if not self.style:
            self.text.append(data)


def read(weeks, today=TODAY):
    """The page's words in one line, and the things it asks the owner to check."""
    page, to_check = weekly.build(weeks, today)
    parser = Text()
    parser.feed(page)
    return " ".join(" ".join(parser.text).split()), to_check


@pytest.fixture
def weeks(tmp_path):
    (tmp_path / "known.txt").write_text(f"# mine\n{KEY} laptop\n{HOME} home\n", encoding="utf-8")
    return tmp_path


def test_a_quiet_week_says_what_it_covers_and_asks_for_nothing(weeks):
    save(weeks, FIRST, login(FIRST))
    save(weeks, SECOND)
    text, to_check = read(weeks)
    assert to_check == []
    assert f"{CLEAN}, 6 to 20 December 2026" in text


@pytest.mark.parametrize("line, reason", [
    (login(FIRST, ip=ATTACKER), f"{ATTACKER} is not in known.txt"),
    (login(FIRST, key="SHA256:other"), "SHA256:other is not in known.txt"),
    (login(FIRST, key=None), "the log does not say which key"),
    (login(FIRST, key=None, method="password"), "password"),
    (login(FIRST, username="root"), "as root"),
])
def test_any_login_that_is_not_known_is_a_warning_until_it_is_dealt_with(weeks, line, reason):
    save(weeks, FIRST, line)
    save(weeks, SECOND)
    for _ in range(2):
        text, to_check = read(weeks)
        assert CHECK in text and CLEAN not in text
        assert len(to_check) == 1 and reason in to_check[0]
        assert "6 to 13 December 2026" in to_check[0] and "once" in to_check[0]
        assert "authorized_keys" in text


def test_a_warning_says_if_the_address_also_attacked(weeks):
    save(weeks, FIRST)
    save(weeks, SECOND, login(SECOND, ip=ATTACKER), ip="203.0.113.2")
    assert "2 failed attempts" in read(weeks)[1][0]


def test_adding_an_address_to_the_known_list_settles_it(weeks):
    save(weeks, SECOND, login(SECOND, ip="198.51.100.8"))
    assert read(weeks)[1]
    with open(weeks / "known.txt", "a", encoding="utf-8") as known:
        known.write("198.51.100.8 office\n")
    assert read(weeks)[1] == []


def test_my_own_failed_attempts_do_not_raise_a_warning(weeks):
    save(weeks, SECOND, login(SECOND), ip=HOME)
    assert read(weeks)[1] == []


def test_with_no_known_list_every_login_is_unfamiliar(weeks):
    (weeks / "known.txt").unlink()
    save(weeks, SECOND, login(SECOND))
    assert "known.txt" in read(weeks)[1][0]


def test_a_login_line_that_cannot_be_read_is_a_warning(weeks):
    for start in (FIRST, SECOND):
        save(weeks, start, f"{start.isoformat()}+00:00 server sshd[1]: Accepted publickey for alice\n".encode(), figures=False)
    text, to_check = read(weeks)
    assert "could not be read" in to_check[0]
    assert CLEAN not in text
    with open(weeks / "known.txt", "a", encoding="utf-8") as known:
        known.write(to_check[1].split("Settling line: ")[1] + "\n")
    assert read(weeks)[1] == to_check[:1]


def test_a_log_with_no_sshd_lines_is_not_counted_as_checked(weeks):
    folder = save(weeks, FIRST)
    (folder / "auth.log").write_text("2026-12-06T00:00:00+00:00 server CRON[1]: session opened\n", encoding="utf-8")
    save(weeks, SECOND)
    text, to_check = read(weeks)
    assert f"{CLEAN}, 13 to 20 December 2026" in text
    assert "6 to 13 December 2026" in to_check[0]
    assert "Delete" not in to_check[0] and "no logs here yet" not in " ".join(to_check)


@pytest.mark.parametrize("line", [f"root@{HOME}@2026-12-32T01:00:00", f"root@{HOME}@2026-12-13T01:00", "unread@soon"])
def test_a_mistyped_line_in_the_known_list_is_a_warning_and_not_a_crash(weeks, line):
    with open(weeks / "known.txt", "a", encoding="utf-8") as known:
        known.write(f"{line}\n")
    save(weeks, SECOND)
    assert line in read(weeks)[1][0]


def test_no_weeks_is_never_reported_as_clean(weeks):
    text, to_check = read(weeks)
    assert "Nothing checked" in text and CLEAN not in text
    assert to_check


def test_a_week_whose_log_is_gone_is_a_warning_and_not_a_crash(weeks):
    (save(weeks, FIRST) / "auth.log").unlink()
    save(weeks, SECOND)
    text, to_check = read(weeks)
    assert "6 to 13 December 2026" in to_check[0] and "auth.log" in to_check[0]
    assert f"{CLEAN}, 13 to 20 December 2026" in text


def test_the_headline_only_covers_the_weeks_that_were_checked(weeks):
    save(weeks, FIRST - timedelta(days=7))
    (save(weeks, FIRST) / "auth.log").unlink()
    save(weeks, SECOND)
    assert f"{CLEAN}, 29 November to 6 December 2026 and 13 to 20 December 2026" in read(weeks)[0]


def test_a_gap_between_weeks_is_left_out_of_the_headline(weeks):
    save(weeks, FIRST - timedelta(days=7))
    save(weeks, SECOND)
    assert f"{CLEAN}, 29 November to 6 December 2026 and 13 to 20 December 2026" in read(weeks)[0]


def test_a_login_that_was_dealt_with_is_settled_until_that_address_logs_in_again(weeks):
    root = login(SECOND + timedelta(hours=1), username="root")
    folder = save(weeks, SECOND, root)
    line = f"root@{HOME}@2026-12-13T01:00:00"
    assert line in read(weeks)[1][0]
    with open(weeks / "known.txt", "a", encoding="utf-8") as known:
        known.write(f"{line} reinstalled the server\n")
    assert read(weeks)[1] == []
    with open(folder / "auth.log", "ab") as log:
        log.write(login(SECOND + timedelta(minutes=30), key="SHA256:other"))
        log.write(login(SECOND + timedelta(hours=2), username="root"))
    warnings = " ".join(read(weeks)[1])
    assert "root logged in" in warnings and "alice logged in" in warnings


def test_a_known_list_that_cannot_be_read_is_a_warning_and_not_a_crash(weeks):
    (weeks / "known.txt").write_text(f"{KEY}\n{HOME}\n", encoding="utf-16")
    save(weeks, SECOND, login(SECOND))
    assert "known.txt could not be read" in " ".join(read(weeks)[1])


def test_a_failed_fetch_stays_on_the_page_until_one_works(weeks, monkeypatch):
    save(weeks, SECOND)

    def refuse(host, folder):
        raise collect.CollectError("It failed.\nThe server said no.")
    monkeypatch.setattr(collect, "collect", refuse)
    weekly.fetch("server", weeks)
    for _ in range(2):
        text, to_check = read(weeks)
        assert "It failed. The server said no." in text and len(to_check) == 1
    monkeypatch.setattr(collect, "collect", lambda host, folder: [])
    weekly.fetch("server", weeks)
    assert read(weeks)[1] == []


def test_logs_that_stop_arriving_are_noticed(weeks):
    save(weeks, SECOND)
    assert read(weeks, date(2026, 12, 28))[1] == []
    assert "No new week since 20 December 2026" in read(weeks, date(2026, 12, 29))[1][0]


def test_gaps_and_weeks_without_figures_are_listed_as_limits(weeks):
    save(weeks, FIRST - timedelta(days=7), figures=False)
    save(weeks, SECOND)
    text, to_check = read(weeks)
    assert to_check == []
    limits = text[text.index("What this page cannot tell you"):]
    assert "No logs between 2026-12-06 and 2026-12-13" in limits
    assert "no figures for 29 November to 6 December 2026" in limits


def test_the_newest_week_without_figures_is_not_replaced_by_an_older_one(weeks):
    save(weeks, FIRST)
    save(weeks, SECOND, figures=False)
    assert "There are no figures for 13 to 20 December 2026" in read(weeks)[0]


@pytest.mark.parametrize("content", ["{", "[]", '{"attempts": {"total": 1}}', "no detections", "no usernames"])
def test_a_damaged_or_old_figures_file_is_treated_as_missing(weeks, content):
    path = save(weeks, SECOND) / "figures.json"
    if content == "no detections":
        content = json.dumps({**json.loads(path.read_text(encoding="utf-8")), "detections": {}})
    elif content == "no usernames":
        figures = json.loads(path.read_text(encoding="utf-8"))
        del figures["top_10_usernames"]
        content = json.dumps(figures)
    path.write_text(content, encoding="utf-8")
    assert "no figures for 13 to 20 December 2026" in read(weeks)[0]


def test_a_username_cannot_add_anything_to_the_page(weeks):
    hostile = '<script>alert(1)</script><img src=x onerror=alert(1)>\x1b[2J'
    attack = f"{SECOND.isoformat()}+00:00 server sshd[1]: Invalid user {hostile} from {ATTACKER} port 1\n".encode()
    save(weeks, SECOND, attack * 5 + login(SECOND, ip=ATTACKER, username="<b>x</b>"))
    page, _ = weekly.build(weeks, TODAY)
    parser = Text()
    parser.feed(page)
    assert not {"script", "img", "b"} & set(parser.tags)
    assert "\x1b" not in page
    assert "default-src 'none'" in page


def test_figures_are_shown_newest_week_first(weeks):
    save(weeks, FIRST)
    save(weeks, SECOND)
    text, _ = read(weeks)
    assert text.index("13 to 20 December 2026", text.index("Every week")) < text.index("6 to 13 December 2026")


def test_the_run_writes_the_page_shows_it_and_fails_when_there_is_something_to_check(weeks, monkeypatch, capsys):
    shown = []
    monkeypatch.setattr(collect, "WEEKS", weeks)
    monkeypatch.setattr(weekly.webbrowser, "open", shown.append)
    monkeypatch.setattr(sys, "argv", ["weekly.py"])
    now = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    save(weeks, now - timedelta(days=7), login(now - timedelta(days=6)))
    weekly.main()
    assert shown == [(weeks / "report.html").as_uri()]
    (weeks / "known.txt").unlink()
    with pytest.raises(SystemExit) as stopped:
        weekly.main()
    assert stopped.value.code == 1
    assert len(shown) == 2
    assert "known.txt" in capsys.readouterr().err
