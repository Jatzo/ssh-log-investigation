"""Fetch the finished weeks of auth.log and fail2ban.log from the server and work out their figures.

    python collect.py server

"server" is a Host in ~/.ssh/config, so the address and username stay out of this repo.
The server starts new logs every Sunday and keeps four old ones. Each old one is a
finished week and gets its own folder in weeks/, which git ignores.
"""
import gzip
import io
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import zlib
from datetime import date, datetime, timedelta
from pathlib import Path

from figures import FAIL2BAN_LINE, cover_same_days, stop
from ssh_report import read_auth_log

ROOT = Path(__file__).resolve().parent
WEEKS = ROOT / "weeks"

# Windows' own ssh is the one that can use the key held by the Windows agent.
SSH = r"C:\Windows\System32\OpenSSH\ssh.exe" if os.name == "nt" else "ssh"
SSH_OPTIONS = [
    "-T", "-a", "-x",
    "-o", "BatchMode=yes",
    "-o", "StrictHostKeyChecking=yes",
    "-o", "ClearAllForwardings=yes",
    "-o", "ConnectTimeout=20",
]
REMOTE_COMMAND = "cd /var/log && tar -cf - auth.log.[1-9]* fail2ban.log.[1-9]*"
FETCH_SECONDS = 300

OLD_LOG = re.compile(r"(auth\.log|fail2ban\.log)\.(\d{1,3})(\.gz)?")
LOG_NAMES = ("auth.log", "fail2ban.log")
WEEK_NAME = re.compile(r"(\d{4}-\d\d-\d\d)_to_(\d{4}-\d\d-\d\d)")
LARGEST_LOG = 200_000_000


class CollectError(Exception):
    """Something the owner has to look at, in words they can act on."""


def fetch(host: str) -> bytes:
    """Every old log on the server, as one tar file. A partial one is never returned."""
    command = [SSH, *SSH_OPTIONS, "--", host, REMOTE_COMMAND]
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=FETCH_SECONDS)
    except subprocess.TimeoutExpired:
        raise CollectError(f"The server took longer than {FETCH_SECONDS} seconds, so nothing was saved.") from None
    except OSError as error:
        raise CollectError(f"ssh could not be started: {error}") from None
    if result.returncode:
        reason = result.stderr.decode("utf-8", errors="replace").strip()
        raise CollectError(f"The logs could not be fetched, so nothing was saved. The server said:\n{reason}")
    return result.stdout


def unpack(archive: bytes) -> tuple[dict[str, list[bytes]], list[str]]:
    """The old logs of each kind, and the files that could not be used.

    Nothing is extracted to disk, so a file name from the server is only ever
    compared with the names expected.
    """
    found: dict[tuple[str, str], list[bytes]] = {}
    problems = []
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
            for member in tar:
                name = OLD_LOG.fullmatch(member.name)
                if not name or not member.isreg():
                    continue
                file = tar.extractfile(member)
                try:
                    content = (gzip.GzipFile(fileobj=file) if name[3] else file).read(LARGEST_LOG + 1)
                except (OSError, EOFError, zlib.error):
                    problems.append(f"{member.name} could not be unpacked.")
                    continue
                if len(content) > LARGEST_LOG:
                    problems.append(f"{member.name} is larger than {LARGEST_LOG:,} bytes, so it was not used.")
                    continue
                found.setdefault((name[1], name[2]), []).append(content)
    except tarfile.TarError as error:
        raise CollectError(f"What the server sent is not a tar file: {error}") from None
    logs: dict[str, list[bytes]] = {name: [] for name in LOG_NAMES}
    for (name, number), copies in sorted(found.items(), key=lambda item: -int(item[0][1])):
        if len(copies) > 1:
            problems.append(f"The server has more than one {name}.{number}, so neither was used.")
        else:
            logs[name] += copies
    return logs, problems


def week_folders(weeks: Path) -> list[Path]:
    return sorted(path for path in weeks.iterdir() if WEEK_NAME.fullmatch(path.name))


def fail2ban_span(content: bytes) -> tuple[datetime, datetime] | None:
    """The first and last time in a fail2ban log, or None if it has none that can be read."""
    lines = content.decode("utf-8", errors="replace").splitlines()
    try:
        times = [datetime.fromisoformat(match[1]) for match in map(FAIL2BAN_LINE.match, lines) if match]
    except ValueError:
        return None
    return (min(times), max(times)) if times else None


def save_week(auth: bytes, fail2ban_logs: list[bytes], weeks: Path) -> str | None:
    """Save one week under its dates. Return its name if it is new, or None if it was already here.

    auth.log is saved whatever state fail2ban's log is in: it shows who got in,
    and the server deletes it after four weeks.
    """
    with tempfile.TemporaryDirectory(dir=weeks) as incoming:
        folder = Path(incoming) / "week"
        folder.mkdir()
        (folder / "auth.log").write_bytes(auth)
        log = read_auth_log(folder / "auth.log")
        if not log.first_time:
            raise CollectError("An old auth.log has no full dates, so the week it covers is not known.")
        week = f"{log.first_time:%Y-%m-%d}_to_{log.last_time:%Y-%m-%d}"
        saved = weeks / week
        if saved.exists():
            if (saved / "auth.log").read_bytes() != auth:
                raise CollectError(f"The auth.log already saved for {week} differs from the server's. Neither was changed.")
            return None
        for content in fail2ban_logs:
            span = fail2ban_span(content)
            if span and cover_same_days(log.first_time, log.last_time, *span):
                (folder / "fail2ban.log").write_bytes(content)
        folder.rename(saved)
        return week


def attackers_that_logged_in(folder: Path, weeks: Path) -> list[str]:
    """Addresses that logged in this week and attacked in any saved week."""
    logins = {login.ip for login in read_auth_log(folder / "auth.log").logins}
    attackers = set()
    for week in week_folders(weeks):
        if (week / "auth.log").exists():
            attackers |= {attempt.ip for attempt in read_auth_log(week / "auth.log").attempts}
    return sorted(logins & attackers)


def work_out(folder: Path) -> None:
    """Run figures.py on a week. figures.json only appears once it is complete."""
    if not (folder / "fail2ban.log").exists():
        raise CollectError(f"{folder.name}: no fail2ban log from the server covers these days, so there are no figures.")
    part = folder / "figures.json.part"
    result = subprocess.run(
        [sys.executable, "-X", "utf8", str(ROOT / "figures.py"), *(str(folder / name) for name in LOG_NAMES), str(part)],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if result.returncode:
        raise CollectError(f"{folder.name}: {result.stderr.strip()}")
    part.replace(folder / "figures.json")


def gaps(weeks: Path) -> dict[str, str]:
    """Stretches with no logs, by the week that follows each one.

    The server deletes old logs, so a gap cannot be filled later.
    """
    names = [folder.name for folder in week_folders(weeks)]
    found = {}
    for before, after in zip(names, names[1:]):
        end, start = WEEK_NAME.fullmatch(before)[2], WEEK_NAME.fullmatch(after)[1]
        if date.fromisoformat(start) - date.fromisoformat(end) > timedelta(days=1):
            found[after] = f"No logs between {end} and {start}."
    return found


def collect(host: str, weeks: Path) -> list[str]:
    """Fetch and work out every week not done yet. Return what went wrong.

    A week with no figures or a gap is a problem on the run that brings it in.
    After that it is only printed, so an old one cannot hide a new one.
    """
    logs, problems = unpack(fetch(host))
    if not logs["auth.log"] and not problems:
        raise CollectError("The server sent no old auth.log.")
    weeks.mkdir(exist_ok=True)
    fetched = set()
    for auth in logs["auth.log"]:
        try:
            name = save_week(auth, logs["fail2ban.log"], weeks)
        except (CollectError, OSError) as error:
            problems.append(str(error))
            continue
        if name:
            fetched.add(name)
            print(f"Fetched {name}")
    for folder in week_folders(weeks):
        if (folder / "figures.json").exists():
            continue
        try:
            # Checked first and printed at once, so nothing that goes wrong
            # later in the run can hide it.
            inside = attackers_that_logged_in(folder, weeks)
            if inside:
                warning = f"{folder.name}: an address that attacked also logged in: {', '.join(inside)}. Check it now."
                print(warning, flush=True)
                problems.append(warning)
            work_out(folder)
            print(f"Worked out {folder.name}")
        except (CollectError, OSError) as error:
            if folder.name in fetched:
                problems.append(str(error))
            else:
                print(f"Still no figures: {error}")
    for after, gap in gaps(weeks).items():
        if after in fetched:
            problems.append(gap)
        else:
            print(gap)
    if not fetched:
        print("No new week on the server")
    return problems


def main() -> None:
    if len(sys.argv) != 2:
        stop("Name the server as it is in your SSH config: python collect.py server")
    sys.stdout.reconfigure(errors="replace")
    print(f"{datetime.now():%Y-%m-%d %H:%M} collecting")
    try:
        problems = collect(sys.argv[1], WEEKS)
    except CollectError as error:
        problems = [str(error)]
    sys.stdout.flush()
    if problems:
        stop("\n".join(problems))
    print("Done")


if __name__ == "__main__":
    main()
