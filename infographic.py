"""Draw the README infographic from figures.json, in a light and a dark version.

    python infographic.py [figures.json] [images]
"""
import json
import sys
from datetime import date, datetime
from pathlib import Path
from typing import Any

from figures import FAIL2BAN_LIMIT, FAIL2BAN_WINDOW, HIDDEN, LOGIN_ATTACKS, SLOW_ATTEMPTS, SLOW_HOURS, stop

# What the Splunk export shows, from before I found three more sshd phrases.
FIRST_COUNT = {"attempts": 6486, "addresses": 410}
# The totals I re-ran in Splunk by hand (screenshots/11-corrected-totals.png).
SPLUNK_CHECKED = {
    "attempts": 6901, "unknown_username": 2962, "real_username": 3939, "addresses": 521, "banned": 30,
}

THEMES = {
    "light": {
        "surface": "#ffffff", "ink": "#1f2328", "muted": "#59636e", "rule": "#d1d9e0", "track": "#eff2f5",
        "s1": "#257de0", "s2": "#f47230", "hour-peak": "#0e3d7e", "alert": "#cf222e",
    },
    "dark": {
        "surface": "#0d1117", "ink": "#f0f6fc", "muted": "#9198a1", "rule": "#3d444d", "track": "#151b23",
        "s1": "#338ced", "s2": "#e76624", "hour-peak": "#9dc8f7", "alert": "#ff7b72",
    },
}

WIDTH = 1200
MARGIN = 56
RIGHT = WIDTH - MARGIN
MIDDLE = 640
LINE = 26
# The username column, and how many letters fit in it.
NAME_WIDTH = 92
NAME_LENGTH = 9

STYLE = """
  text { font-family: var(--font); fill: var(--ink); font-variant-numeric: tabular-nums; }
  .label { font-size: 20px; fill: var(--muted); }
  .head { font-size: 46px; font-weight: 700; }
  .title { font-size: 27px; font-weight: 600; }
  .body { font-size: 20px; }
  .strong { font-weight: 600; }
  .small { font-size: 18px; fill: var(--muted); }
  .num { font-size: 18px; font-weight: 600; }
  .big { font-size: 46px; font-weight: 700; }
  .alert { fill: var(--alert); }
  .rule { stroke: var(--rule); stroke-width: 1; }
  .bg { fill: var(--surface); }
  .s1 { fill: var(--s1); } .s2 { fill: var(--s2); } .track { fill: var(--track); }
  .peak { fill: var(--hour-peak); }
"""
FONT = "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"


def why_not(figures: dict[str, Any]) -> str | None:
    """Why these figures cannot carry the headline "Nobody did", or None if they can.

    A login from an address that never attacked is taken to be the owner's.
    """
    logins = figures["logins"]
    if not any(row["attempts"] for row in figures["attempts_by_hour"]):
        return "There are no attempts with a readable time to draw."
    if logins["addresses_that_also_attacked"]:
        return "An address that attacked also logged in, so the headline would be false."
    if logins["with_password"] or logins["failed_passwords"] or logins["with_other_method"]:
        return "The log has logins or guesses without a key, so the keys-only claim would be false."
    if logins["as_root"]:
        return "root has logged in, so the claim that root is refused would be false."
    if figures["detections"]["slow_brute_force"] is None:
        return "The detections were not checked, so their results cannot be shown."
    return None


def splunk_agrees(figures: dict[str, Any]) -> bool:
    attempts = figures["attempts"]
    return SPLUNK_CHECKED == {
        "attempts": attempts["total"],
        "unknown_username": attempts["unknown_username"],
        "real_username": attempts["real_username"],
        "addresses": figures["attackers"]["addresses"],
        "banned": figures["fail2ban"]["attackers_banned"],
    }


def days(first: date, last: date) -> str:
    """Two dates as they would be said, such as "13 to 19 December 2026"."""
    end = f"{last.day} {last:%B %Y}"
    if first == last:
        return end
    if (first.year, first.month) == (last.year, last.month):
        return f"{first.day} to {end}"
    if first.year == last.year:
        return f"{first.day} {first:%B} to {end}"
    return f"{first.day} {first:%B %Y} to {end}"


def date_range(figures: dict[str, Any]) -> str:
    """The days the log covers."""
    logs = figures["logs"]
    return days(datetime.fromisoformat(logs["auth_first"]).date(), datetime.fromisoformat(logs["auth_last"]).date())


def slow_attackers(figures: dict[str, Any]) -> list[dict[str, Any]]:
    """Listed addresses that fail2ban saw and never banned, the most seen first."""
    slow = [
        row for row in figures["fail2ban"]["addresses"]
        if not row["bans"] and 0 < row["most_in_10_minutes"] < FAIL2BAN_LIMIT
    ]
    return sorted(slow, key=lambda row: (-row["seen"], row["address"]))


def escape(text: str) -> str:
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def short_name(name: str) -> str:
    if name == HIDDEN:
        return "(hidden)"
    return name if len(name) <= NAME_LENGTH else name[:NAME_LENGTH - 1] + "…"


def wrap(text: str, width: int) -> list[str]:
    lines = [""]
    for word in text.split():
        if lines[-1] and len(lines[-1]) + 1 + len(word) > width:
            lines.append(word)
        else:
            lines[-1] = f"{lines[-1]} {word}".strip()
    return lines


class Canvas:
    """The SVG elements drawn so far."""

    def __init__(self) -> None:
        self.elements: list[str] = []

    def text(self, x: float, y: float, text: str, style: str, anchor: str = "start") -> None:
        self.elements.append(f'<text x="{x}" y="{y}" class="{style}" text-anchor="{anchor}">{escape(text)}</text>')

    def paragraph(self, x: float, y: float, text: str, style: str, width: int) -> None:
        for number, line in enumerate(wrap(text, width)):
            self.text(x, y + number * LINE, line, style)

    def bar(self, x: float, y: float, width: float, height: float, radius: int, style: str, title: str = "") -> None:
        shape = f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="{radius}" class="{style}"'
        self.elements.append(f"{shape}><title>{title}</title></rect>" if title else f"{shape}/>")

    def rule(self, y: float, x: float = MARGIN) -> None:
        self.elements.append(f'<line x1="{x}" y1="{y}" x2="{RIGHT}" y2="{y}" class="rule"/>')


# Each section draws from the given height down and returns the height it ends at.


def draw_headline(canvas: Canvas, y: int, figures: dict[str, Any]) -> int:
    addresses = figures["attackers"]["addresses"]
    canvas.text(MARGIN, y + 72, f"SSH log investigation of my own Ubuntu server, {date_range(figures)}", "label")
    canvas.text(MARGIN, y + 136, f"{figures['attempts']['total']:,} attempts to get in. Nobody did.", "head")
    canvas.text(
        MARGIN, y + 176,
        f"{addresses:,} addresses tried. The server only accepts keys, so there was never a password to guess.", "body",
    )
    return y + 216


def draw_attempts(canvas: Canvas, y: int, figures: dict[str, Any]) -> int:
    attempts = figures["attempts"]
    unknown, real = attempts["unknown_username"], attempts["real_username"]
    y += 48
    canvas.text(MARGIN, y, "Attacks by kind", "title")
    width = MIDDLE - MARGIN - 64
    split = round(width * unknown / attempts["total"])
    top = y + 28
    canvas.bar(MARGIN, top, max(split - 1, 0), 36, 4, "s1")
    canvas.bar(MARGIN + split + 1, top, max(width - split - 1, 0), 36, 4, "s2")
    canvas.bar(MARGIN, top + 62, 14, 14, 3, "s1")
    canvas.text(MARGIN + 24, top + 74, f"{unknown:,} with a username that does not exist", "body")
    canvas.bar(MARGIN, top + 92, 14, 14, 3, "s2")
    canvas.text(MARGIN + 24, top + 104, f"{real:,} with a real username but no key", "body")
    root = f"{attempts['real_username_root']:,} of all attempts were on root, which the server refuses outright."
    canvas.paragraph(MARGIN, top + 144, root, "small", 52)

    canvas.text(MIDDLE, y, "Usernames tried most", "title")
    names = figures["top_10_usernames"][:6]
    left = MIDDLE + NAME_WIDTH
    width = RIGHT - left - 64
    for number, row in enumerate(names):
        top = y + 26 + number * 34
        canvas.text(MIDDLE, top + 15, short_name(row["username"]), "body")
        canvas.bar(left, top + 3, width, 16, 4, "track")
        canvas.bar(left, top + 3, max(4, round(width * row["attempts"] / names[0]["attempts"])), 16, 4, "s1")
        canvas.text(RIGHT, top + 15, f"{row['attempts']:,}", "num", "end")
    return y + 238


def draw_hours(canvas: Canvas, y: int, figures: dict[str, Any]) -> int:
    counts = [row["attempts"] for row in figures["attempts_by_hour"]]
    peak, quiet = max(counts), min(counts)
    y += 48
    canvas.text(MARGIN, y, "Attacks by hour of the day (UTC)", "title")
    height = 150
    base = y + 36 + height
    slot = (RIGHT - MARGIN) / 24
    for hour, count in enumerate(counts):
        bar = round(height * count / peak)
        x = MARGIN + hour * slot + 3
        style = "peak" if count == peak else "s1"
        canvas.bar(round(x, 1), base - bar, round(slot - 6, 1), bar, 4, style, f"{hour:02d}:00 {count}")
        if hour % 3 == 0:
            canvas.text(round(x + (slot - 6) / 2), base + 22, f"{hour:02d}:00", "small", "middle")
    for count, label in ((peak, f"{peak:,} at {counts.index(peak):02d}:00"), (quiet, f"{quiet:,}")):
        middle = round(MARGIN + counts.index(count) * slot + slot / 2)
        canvas.text(middle, base - round(height * count / peak) - 10, label, "num", "middle")
    return base + 48


def draw_defences(canvas: Canvas, y: int, figures: dict[str, Any]) -> int:
    no_login, too_slow = figures["penalties"]["no_login_attempt"], figures["penalties"]["over_login_grace_time"]
    y += 48
    canvas.text(MARGIN, y, "What kept them out", "title")
    blocks = [
        ("Keys only", "Off", "password logins, so there is no password to guess"),
        ("Root refused", f"{figures['attempts']['real_username_root']:,}",
         "root attempts that could not work even with a key"),
        ("Per-source penalties", f"{no_login + too_slow:,}",
         f"slow-downs: {no_login:,} for not logging in, {too_slow:,} for taking too long"),
    ]
    for number, (name, value, detail) in enumerate(blocks):
        x = MARGIN + number * (RIGHT - MARGIN) / 3
        canvas.text(x, y + 36, name, "body strong")
        canvas.text(x, y + 84, value, "big")
        canvas.paragraph(x, y + 114, detail, "small", 34)
    return y + 196


def draw_fail2ban(canvas: Canvas, y: int, figures: dict[str, Any]) -> int:
    fail2ban = figures["fail2ban"]
    y += 48
    canvas.text(MARGIN, y, "Where fail2ban fell short", "title")
    window = FAIL2BAN_WINDOW.seconds // 60
    settings = f"Set to ban for 10 minutes after {FAIL2BAN_LIMIT} failures within {window} minutes."
    canvas.text(MARGIN, y + 30, settings, "small")
    canvas.text(MARGIN, y + 84, f"{fail2ban['attackers_banned']:,} of {figures['attackers']['addresses']:,}", "big")
    canvas.text(MARGIN, y + 112, "attacking addresses banned", "small")
    canvas.text(MARGIN, y + 168, f"{fail2ban['attackers_never_seen']:,}", "big alert")
    never_seen = (
        "attacking addresses it never saw. Its default filter skips a real username with no key, "
        "unless the attempt hits the try limit."
    )
    canvas.paragraph(MARGIN, y + 196, never_seen, "small", 40)

    slow = slow_attackers(figures)[:3]
    columns = [
        ("Address", "address", MIDDLE, "start"), ("Seen", "seen", MIDDLE + 250, "end"),
        (f"Most in {window} min", "most_in_10_minutes", MIDDLE + 400, "end"), ("Bans", "bans", RIGHT, "end"),
    ]
    if slow:
        canvas.text(MIDDLE, y + 66, "Slow attackers never reached the limit", "body strong")
        for label, _, x, anchor in columns:
            canvas.text(x, y + 100, label, "small", anchor)
    for number, row in enumerate(slow):
        line = y + 134 + number * 32
        canvas.rule(line - 22, MIDDLE)
        for _, key, x, anchor in columns:
            value = row[key]
            canvas.text(x, line, value if key == "address" else f"{value:,}", "body" if key == "address" else "num", anchor)
    if any(row["bans"] > 1 for row in fail2ban["addresses"]):
        canvas.paragraph(MIDDLE, y + 250, "Bursty attackers were caught, then came back when each ban ran out.", "small", 50)
    return y + 330


def draw_detections(canvas: Canvas, y: int, figures: dict[str, Any]) -> int:
    slow = figures["detections"]["slow_brute_force"]
    banned = slow["addresses_banned"]
    y += 48
    canvas.text(MARGIN, y, "Two detections I wrote", "title")
    detections = [
        ("Slow SSH brute force", "T1110",
         f"{SLOW_ATTEMPTS} or more tries in a day, spread over {SLOW_HOURS} or more hours.",
         f"{slow['address_days']:,} address-days across {slow['addresses']:,} addresses, "
         f"{banned or 'none'} of them ever banned by fail2ban."),
        ("Login after attacks", "T1078",
         f"{LOGIN_ATTACKS} or more attacks from one address, then a login from it.",
         "Nothing on my real log. On a made-up test log it flags the one attacker that gets in."),
    ]
    for number, (name, technique, rule, result) in enumerate(detections):
        x = MARGIN + number * (RIGHT - MARGIN) / 2
        canvas.text(x, y + 36, name, "body strong")
        canvas.text(x, y + 60, f"MITRE ATT&CK {technique}", "small")
        canvas.paragraph(x, y + 92, rule, "body", 46)
        canvas.paragraph(x, y + 160, result, "small", 52)
    return y + 220


def draw_sources(canvas: Canvas, y: int, figures: dict[str, Any]) -> int:
    canvas.text(MARGIN, y + 40, "Counted from my server's auth.log and fail2ban.log with figures.py.", "small")
    if not splunk_agrees(figures):
        return y + 76
    checked = (
        f"The Splunk export shows my first count ({FIRST_COUNT['attempts']:,} attempts, "
        f"{FIRST_COUNT['addresses']:,} addresses). Re-run with the corrected searches, "
        "Splunk matches the totals here exactly."
    )
    canvas.paragraph(MARGIN, y + 90, checked, "small", 110)
    return y + 90 + (len(wrap(checked, 110)) - 1) * LINE + 36


SECTIONS = [draw_headline, draw_attempts, draw_hours, draw_defences, draw_fail2ban, draw_detections, draw_sources]


def draw(figures: dict[str, Any], theme: dict[str, str]) -> str:
    """The whole infographic as SVG."""
    canvas = Canvas()
    height = 0
    for number, section in enumerate(SECTIONS):
        if number:
            canvas.rule(height)
        height = section(canvas, height, figures)

    attempts, fail2ban = figures["attempts"], figures["fail2ban"]
    addresses = figures["attackers"]["addresses"]
    busiest = max(figures["attempts_by_hour"], key=lambda row: row["attempts"])
    dates = date_range(figures)
    description = (
        f"{attempts['total']:,} attempts from {addresses:,} addresses, nobody got in. "
        f"{attempts['unknown_username']:,} unknown usernames, {attempts['real_username']:,} real usernames. "
        f"Busiest hour {busiest['hour']:02d}:00 ({busiest['attempts']:,}). "
        f"fail2ban banned {fail2ban['attackers_banned']:,} of {addresses:,} addresses "
        f"and never saw {fail2ban['attackers_never_seen']:,}."
    )
    colours = " ".join(f"--{name}: {value};" for name, value in theme.items())
    return "\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" width="{WIDTH}" height="{height}" '
        f'role="img" aria-label="Infographic: {attempts["total"]:,} SSH attempts on my server, nobody got in">',
        f"<title>SSH attacks on my server, {dates}</title>",
        f"<desc>{description}</desc>",
        f"<style>\n  :root, svg {{ {colours} --font: {FONT}; }}{STYLE}</style>",
        f'<rect width="{WIDTH}" height="{height}" class="bg"/>',
        *canvas.elements,
        "</svg>\n",
    ])


def main() -> None:
    if len(sys.argv) > 3:
        stop("Too many arguments: python infographic.py [figures.json] [images]")
    source = Path(sys.argv[1] if len(sys.argv) > 1 else "figures.json")
    folder = Path(sys.argv[2] if len(sys.argv) > 2 else "images")
    if not source.is_file():
        stop(f"No figures at {source}. Run figures.py first.")
    try:
        figures = json.loads(source.read_text(encoding="utf-8"))
    except ValueError:
        stop(f"{source} is not a figures file. Run figures.py again.")
    problem = why_not(figures)
    if problem:
        stop(f"{problem} Nothing was drawn.")
    folder.mkdir(parents=True, exist_ok=True)
    for name, theme in THEMES.items():
        path = folder / f"infographic-{name}.svg"
        path.write_text(draw(figures, theme), encoding="utf-8", newline="\n")
        print(f"Drawn {path}")


if __name__ == "__main__":
    main()
