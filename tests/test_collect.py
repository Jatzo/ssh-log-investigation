import gzip
import io
import json
import subprocess
import sys
import tarfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import collect  # noqa: E402

FIRST = datetime(2026, 12, 6)
SECOND = datetime(2026, 12, 13)


def auth_log(start, ip="203.0.113.1", days=7):
    times = (start, start + timedelta(days=days))
    return "".join(
        f"{time.isoformat()}+00:00 server sshd[1]: Invalid user admin from {ip} port 1\n" for time in times
    ).encode()


def fail2ban_log(start, ip="203.0.113.1", days=7):
    times = (start, start + timedelta(days=days))
    return "".join(
        f"{time:%Y-%m-%d %H:%M:%S},000 fail2ban.filter [9]: INFO [sshd] Found {ip} - x\n" for time in times
    ).encode()


STARTED = b"2026-12-06 00:00:00,000 fail2ban.server [9]: INFO Starting\n2026-12-13 00:00:00,000 fail2ban.server [9]: INFO Exiting\n"


def key_login(time, ip="203.0.113.1"):
    return f"{time.isoformat()}+00:00 server sshd[1]: Accepted publickey for deploy from {ip} port 1 ssh2\n".encode()


def week(number, start, **options):
    files = {f"auth.log.{number}": auth_log(start, **options), f"fail2ban.log.{number}": fail2ban_log(start, **options)}
    if number == 1:
        return files
    return {f"{name}.gz": gzip.compress(content) for name, content in files.items()}


def archive(files, links=()):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as tar:
        for name, content in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(content)
            tar.addfile(member, io.BytesIO(content))
        for name in links:
            member = tarfile.TarInfo(name)
            member.type = tarfile.SYMTYPE
            member.linkname = "/etc/passwd"
            tar.addfile(member)
    return output.getvalue()


@pytest.fixture
def server(monkeypatch):
    """What the server would send back. Tests fill it in."""
    files = {}
    monkeypatch.setattr(collect, "fetch", lambda host: archive(files))
    return files


def folders(weeks):
    return sorted(path.name for path in weeks.iterdir())


def test_each_finished_week_gets_its_logs_and_figures(tmp_path, server):
    server.update({**week(1, SECOND), **week(2, FIRST)})
    assert collect.collect("server", tmp_path) == []
    assert folders(tmp_path) == ["2026-12-06_to_2026-12-13", "2026-12-13_to_2026-12-20"]
    first = tmp_path / "2026-12-06_to_2026-12-13"
    assert (first / "auth.log").read_bytes() == auth_log(FIRST)
    assert json.loads((first / "figures.json").read_text(encoding="utf-8"))["attempts"]["total"] == 2


def test_a_week_already_collected_is_left_alone_when_its_number_moves_on(tmp_path, server):
    server.update(week(1, FIRST))
    collect.collect("server", tmp_path)
    figures = tmp_path / "2026-12-06_to_2026-12-13" / "figures.json"
    figures.write_text("kept", encoding="utf-8")
    server.clear()
    server.update({**week(1, SECOND), **week(2, FIRST)})
    assert collect.collect("server", tmp_path) == []
    assert figures.read_text(encoding="utf-8") == "kept"
    assert len(folders(tmp_path)) == 2


def test_two_different_logs_for_the_same_days_are_reported_and_not_overwritten(tmp_path, server):
    server.update(week(1, FIRST))
    collect.collect("server", tmp_path)
    server.update(week(1, FIRST, ip="203.0.113.2"))
    problems = collect.collect("server", tmp_path)
    assert "differ" in problems[0]
    assert (tmp_path / "2026-12-06_to_2026-12-13" / "auth.log").read_bytes() == auth_log(FIRST)


def test_a_week_without_figures_is_tried_again_after_it_has_left_the_server(tmp_path, server):
    server.update(week(1, FIRST))
    collect.collect("server", tmp_path)
    folder = tmp_path / "2026-12-06_to_2026-12-13"
    (folder / "figures.json").rename(folder / "figures.json.part")
    server.clear()
    server.update(week(1, SECOND))
    assert collect.collect("server", tmp_path) == []
    assert json.loads((folder / "figures.json").read_text(encoding="utf-8"))
    assert not (folder / "figures.json.part").exists()


def test_a_week_that_figures_refuses_is_reported_and_the_others_carry_on(tmp_path, server):
    server.update({**week(1, SECOND), **week(2, FIRST)})
    server["fail2ban.log.2.gz"] = gzip.compress(STARTED)
    problems = collect.collect("server", tmp_path)
    assert len(problems) == 1
    assert "2026-12-06_to_2026-12-13" in problems[0] and "fail2ban saw no sshd attempts" in problems[0]
    assert not (tmp_path / "2026-12-06_to_2026-12-13" / "figures.json").exists()
    assert (tmp_path / "2026-12-13_to_2026-12-20" / "figures.json").exists()


def test_a_refused_week_fails_only_the_run_that_fetched_it(tmp_path, server, capsys):
    server.update({**week(1, FIRST), "fail2ban.log.1": STARTED})
    assert len(collect.collect("server", tmp_path)) == 1
    capsys.readouterr()
    assert collect.collect("server", tmp_path) == []
    assert "Still no figures: 2026-12-06_to_2026-12-13" in capsys.readouterr().out


def test_an_attacker_that_logs_in_fails_the_run_and_is_named(tmp_path, server, capsys):
    server.update(week(1, FIRST))
    server["auth.log.1"] += key_login(FIRST + timedelta(days=1))
    problems = collect.collect("server", tmp_path)
    assert problems == ["2026-12-06_to_2026-12-13: an address that attacked also logged in: 203.0.113.1. Check it now."]
    assert (tmp_path / "2026-12-06_to_2026-12-13" / "figures.json").exists()
    assert collect.collect("server", tmp_path) == []


def test_a_login_is_compared_with_the_attackers_of_earlier_weeks(tmp_path, server):
    server.update({**week(2, FIRST), **week(1, SECOND, ip="203.0.113.2")})
    server["auth.log.1"] += key_login(SECOND + timedelta(days=1))
    problems = collect.collect("server", tmp_path)
    assert len(problems) == 1 and problems[0].startswith("2026-12-13_to_2026-12-20") and "203.0.113.1." in problems[0]


@pytest.mark.parametrize("fail2ban", [
    None, b"", b"\x1f\x8b broken", STARTED, fail2ban_log(FIRST - timedelta(days=7)),
    b"2026-13-45 99:00:00,000 fail2ban.filter [9]: INFO x\n",
])
def test_a_bad_fail2ban_log_never_costs_the_auth_log_or_hides_a_login(tmp_path, server, fail2ban):
    server["auth.log.1"] = auth_log(FIRST) + key_login(FIRST + timedelta(days=1))
    if fail2ban is not None:
        server["fail2ban.log.1"] = fail2ban
    problems = collect.collect("server", tmp_path)
    assert (tmp_path / "2026-12-06_to_2026-12-13" / "auth.log").read_bytes() == server["auth.log.1"]
    assert any("also logged in: 203.0.113.1" in problem for problem in problems)
    assert any("fail2ban" in problem for problem in problems)


def test_logs_are_matched_by_their_days_and_not_their_numbers(tmp_path, server):
    server.update({"auth.log.1": auth_log(SECOND), "auth.log.2": auth_log(FIRST)})
    server.update({"fail2ban.log.2": fail2ban_log(SECOND), "fail2ban.log.3": fail2ban_log(FIRST)})
    assert collect.collect("server", tmp_path) == []
    assert (tmp_path / "2026-12-06_to_2026-12-13" / "fail2ban.log").read_bytes() == fail2ban_log(FIRST)


def test_a_warning_is_given_again_if_the_run_was_cut_short(tmp_path, server, monkeypatch):
    server["auth.log.1"], server["fail2ban.log.1"] = auth_log(FIRST) + key_login(FIRST + timedelta(days=1)), fail2ban_log(FIRST)
    def killed(folder):
        raise KeyboardInterrupt
    with monkeypatch.context() as patch, pytest.raises(KeyboardInterrupt):
        patch.setattr(collect, "work_out", killed)
        collect.collect("server", tmp_path)
    assert any("also logged in" in problem for problem in collect.collect("server", tmp_path))


def test_two_copies_of_one_old_log_are_not_guessed_between(tmp_path, server):
    server.update({**week(2, FIRST), "auth.log.2": auth_log(SECOND)})
    assert "more than one auth.log.2" in collect.collect("server", tmp_path)[0]
    assert folders(tmp_path) == []


def test_a_file_error_in_one_week_does_not_stop_the_others(tmp_path, server):
    server.update(week(2, FIRST))
    collect.collect("server", tmp_path)
    folder = tmp_path / "2026-12-06_to_2026-12-13"
    (folder / "auth.log").rename(folder / "moved")
    server.update(week(1, SECOND))
    assert len(collect.collect("server", tmp_path)) == 1
    assert (tmp_path / "2026-12-13_to_2026-12-20" / "figures.json").exists()


@pytest.mark.parametrize("change, message", [
    ({"auth.log.2.gz": b"\x1f\x8b broken"}, "could not be unpacked"),
    ({"auth.log.2.gz": gzip.compress(b"x")[:10] + b"\xff" * 20}, "could not be unpacked"),
    ({"auth.log.2.gz": gzip.compress(b"")}, "no full dates"),
    ({"auth.log.2.gz": gzip.compress(b"no dates here\n")}, "no full dates"),
])
def test_a_bad_file_only_costs_its_own_week(tmp_path, server, change, message):
    server.update({**week(1, SECOND), **week(2, FIRST), **change})
    problems = collect.collect("server", tmp_path)
    assert len(problems) == 1 and message in problems[0]
    assert folders(tmp_path) == ["2026-12-13_to_2026-12-20"]


def test_a_file_that_unpacks_too_large_is_refused(tmp_path, server, monkeypatch):
    monkeypatch.setattr(collect, "LARGEST_LOG", 50)
    server.update(week(2, FIRST))
    assert "larger than" in collect.collect("server", tmp_path)[0]
    assert folders(tmp_path) == []


def test_only_plain_log_files_are_read_from_the_server():
    names = ["../auth.log.1", "auth.log.1/../../x", "auth.log.1.sh", "/etc/auth.log.1", "auth.log"]
    assert collect.unpack(archive({name: b"x" for name in names}, links=["auth.log.1"])) == ({"auth.log": [], "fail2ban.log": []}, [])


def test_a_gap_fails_the_run_that_finds_it_and_is_only_noted_after(tmp_path, server, capsys):
    server.update({**week(1, SECOND + timedelta(days=7)), **week(2, FIRST)})
    assert "No logs between 2026-12-13 and 2026-12-20" in collect.collect("server", tmp_path)[0]
    capsys.readouterr()
    assert collect.collect("server", tmp_path) == []
    assert "No logs between 2026-12-13 and 2026-12-20" in capsys.readouterr().out


def answer(code, output=b"", errors=b""):
    return lambda *args, **kwargs: subprocess.CompletedProcess(args, code, output, errors)


def test_a_failed_or_partial_download_is_never_used(monkeypatch):
    monkeypatch.setattr(collect.subprocess, "run", answer(2, archive(week(1, FIRST)), b"tar: auth.log.2.gz: Permission denied"))
    with pytest.raises(collect.CollectError, match="Permission denied"):
        collect.fetch("server")


def test_a_server_that_does_not_answer_is_a_plain_message(monkeypatch):
    def hang(*args, **kwargs):
        raise subprocess.TimeoutExpired("ssh", 1)
    monkeypatch.setattr(collect.subprocess, "run", hang)
    with pytest.raises(collect.CollectError, match="took longer than"):
        collect.fetch("server")


def test_the_connection_checks_the_server_and_forwards_nothing(monkeypatch):
    seen = []
    monkeypatch.setattr(collect.subprocess, "run", lambda command, **kwargs: seen.extend(command) or answer(0)())
    collect.fetch("-oProxyCommand=calc")
    assert "StrictHostKeyChecking=yes" in seen and "BatchMode=yes" in seen and "-a" in seen
    assert seen.index("--") == seen.index("-oProxyCommand=calc") - 1


def test_collected_logs_can_never_be_committed():
    paths = ["weeks/2026-12-06_to_2026-12-13/figures.json", "weeks/collect.log", "elsewhere/auth.log", "elsewhere/fail2ban.log.2.gz"]
    ignored = subprocess.run(["git", "check-ignore", *paths], cwd=ROOT, capture_output=True, text=True).stdout.split()
    assert ignored == paths


def test_no_server_named_is_a_plain_message():
    result = subprocess.run([sys.executable, str(ROOT / "collect.py")], capture_output=True, text=True)
    assert result.returncode == 1
    assert "python collect.py" in result.stderr
