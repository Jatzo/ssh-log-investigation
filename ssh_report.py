import re
import sys
from collections import Counter
from pathlib import Path

# Read the log named on the command line, or auth.log next to this script.
if len(sys.argv) > 1:
    LOG = Path(sys.argv[1])
else:
    LOG = Path(__file__).parent / "auth.log"

if not LOG.is_file():
    print(f"No log file at {LOG}")
    sys.exit(1)

# The two kinds of attack line, with brackets around the parts to keep.
INVALID_USER = re.compile(r"Invalid user (.*) from (\S+) port")
REAL_USER_NO_KEY = re.compile(r"Connection closed by authenticating user (\S+) (\S+) port")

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

        match = INVALID_USER.search(line)
        if match:
            invalid_user += 1
        else:
            match = REAL_USER_NO_KEY.search(line)
            if match:
                real_user_no_key += 1

        if match:
            username, ip = match.groups()
            ips[ip] += 1
            usernames[username or "(empty)"] += 1
            hour = line[11:13]
            if hour.isdigit() and line[13:14] == ":":
                hours[hour] += 1
            else:
                bad_time += 1
        elif "Accepted publickey" in line:
            logged_in_key += 1
        elif "Accepted password" in line:
            logged_in_password += 1
        elif "Failed password" in line:
            failed_password += 1
        elif "srclimit_penalise" in line:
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