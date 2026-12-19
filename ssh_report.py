import re
import sys
from collections import Counter
from pathlib import Path

# Broken bytes in a username are read as the Unicode replacement mark. Windows
# cannot write that mark to a file or a pipe, so print "?" instead of crashing.
sys.stdout.reconfigure(errors="replace")

# Read the log named on the command line, or auth.log next to this script.
if len(sys.argv) > 1:
    LOG = Path(sys.argv[1])
else:
    LOG = Path(__file__).parent / "auth.log"

if not LOG.is_file():
    print(f"No log file at {LOG}")
    sys.exit(1)

# Every pattern is matched on sshd's own words straight after the time, host
# and process name. An attacker picks the username, so a phrase found further
# along the line could be one they typed. The time is either ISO (current
# Ubuntu) or "Dec 13 07:00:00" (Ubuntu 22.04 and older).
SSHD = r"(?:\S+|\w{3} +\d+ \d\d:\d\d:\d\d) \S+ sshd\S*: "

# The two kinds of attack line, with brackets around the parts to keep.
INVALID_USER = re.compile(SSHD + r"Invalid user (.*) from (\S+) port")
# sshd ends a real-username attempt with one of four phrases, depending on
# how the connection ended. "Disconnecting" means it hit the try limit.
REAL_USER_NO_KEY = re.compile(
    SSHD + r"(?:Connection closed by|Disconnected from|Connection reset by|Disconnecting) "
    r"authenticating user (\S+) (\S+) port"
)

LOGIN_KEY = re.compile(SSHD + r"Accepted publickey for ")
LOGIN_PASSWORD = re.compile(SSHD + r"Accepted password for ")
FAILED_PASSWORD = re.compile(SSHD + r"Failed password for ")
PENALTY = re.compile(SSHD + r"srclimit_penalise: ")

total = 0

# Attacks
invalid_user = 0
real_user_no_key = 0
ips = Counter()
usernames = Counter()
hours = Counter()
bad_time = 0

# Logins
logged_in_key = 0
logged_in_password = 0

# Proof the defences worked
failed_password = 0
penalty_no_auth = 0
penalty_too_slow = 0

with open(LOG, encoding="utf-8", errors="replace") as f:
    for line in f:
        total += 1

        match = INVALID_USER.match(line)
        if match:
            invalid_user += 1
        else:
            match = REAL_USER_NO_KEY.match(line)
            if match:
                real_user_no_key += 1

        if match:
            username, ip = match.groups()
            ips[ip] += 1
            usernames[username or "(empty)"] += 1
            # ISO puts the hour after the "T"; "Dec  3 07:00:00" puts it at 7.
            if line[10:11] == "T":
                hour, colon = line[11:13], line[13:14]
            else:
                hour, colon = line[7:9], line[9:10]
            if hour.isdigit() and hour < "24" and colon == ":":
                hours[hour] += 1
            else:
                bad_time += 1
        elif LOGIN_KEY.match(line):
            logged_in_key += 1
        elif LOGIN_PASSWORD.match(line):
            logged_in_password += 1
        elif FAILED_PASSWORD.match(line):
            failed_password += 1
        elif PENALTY.match(line):
            if "without attempting authentication" in line:
                penalty_no_auth += 1
            elif "LoginGraceTime" in line:
                penalty_too_slow += 1

print(f"Log file:                       {LOG.name}")
print(f"Total lines:                    {total}")
print()
print("Attacks")
print(f"  Unknown username tried:       {invalid_user}")
print(f"  Real username, no key:        {real_user_no_key}")
print(f"  Different attacking IPs:      {len(ips)}")
print(f"  Attack lines with a bad time: {bad_time}")
print()
print("Logins")
print(f"  With a key:                   {logged_in_key}")
print(f"  With a password:              {logged_in_password}")
print()
print("Defences")
print(f"  Password guesses that failed: {failed_password}  (0 means passwords are switched off)")
print(f"  Slowed for not logging in:    {penalty_no_auth}")
print(f"  Slowed for taking too long:   {penalty_too_slow}")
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