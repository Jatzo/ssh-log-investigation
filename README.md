# ssh-log-investigation

SSH log investigation: a week of attacks on my own server!

I run a small Ubuntu server with SSH open to the internet. For one week, 13 to 19 December 2026, I took its `auth.log` and `fail2ban.log` and investigated them the way a SOC analyst would: parsed them in Python, searched them in Splunk, checked them against fail2ban and wrote two detections mapped to MITRE ATT&CK.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/infographic-dark.svg">
  <img src="images/infographic-light.svg" alt="Infographic: 6,901 SSH attempts from 521 addresses in a week, nobody got in. Attacks by kind, by hour and by username, what kept them out, where fail2ban fell short and the two detections.">
</picture>

The Splunk dashboard and detection results are in [the Splunk export (PDF)](splunk/dashboard-export.pdf). **The export shows my first count: 6,486 attempts from 410 addresses.** I later found three more ways sshd logs a failed real-username attempt, which brought the totals to the figures here. I have not re-run Splunk with the corrected searches yet.

## In short

- **6,901 attempts from 521 addresses in a week. Nobody got in.** Every login was one of mine, with a key.
- **2,962 used a username that does not exist. 3,939 used a real one. 3,916 of those were root.** The server refuses root, so those could never have worked.
- **fail2ban banned 30 of the 521 addresses.** In its default mode it ignored most real-username attempts, so it never saw 265 addresses. Slow attackers stayed under its limit all week.
- **I wrote two detections for what it missed**, one for slow brute force and one for a login after attacks.

## How I hardened the server

I set the server up before this investigation. The logs are the evidence that each setting held under a week of real attacks.

| Setting | What it does | What the logs show |
|---|---|---|
| Keys only (`passwordauthentication no`, `kbdinteractiveauthentication no`) | Nobody can log in with a password | Not one `Failed password` or `Accepted password` line. Attackers drop out before any password stage. |
| Root login off (`permitrootlogin no`) | root cannot log in, even with a key | 3,916 root attempts, all refused |
| Three tries per connection (`maxauthtries 3`) | An attacker must reconnect after three failures | 26 connections cut off at the limit |
| fail2ban SSH jail, on its default settings | Bans an address for 10 minutes after 5 failures in 10 minutes | 93 bans covering 30 addresses |
| UFW firewall | Drops traffic the rules do not allow | On and logging blocks |

One more defence did real work that I cannot take credit for. OpenSSH's per-source penalties are on by default in newer versions. They slowed down misbehaving addresses 8,268 times: 7,716 for connecting without trying to log in. 552 were for taking longer than the 120-second login grace time.

The investigation also showed where my hardening falls short. That is in "What I would change" below.

## What I found

**The attacks were constant, with a morning lean.** The busiest hour was 09:00 UTC with 416 attempts and the quietest was 19:00 with 153. The log starts and ends mid-morning, so I checked it per day too: about 59 against 26.

**A small group was busier than the rest.** The top 10 of 521 addresses made 1,696 attempts, a quarter of the week. The busiest, 171.253.169.139, made 326. 80.94.95.115 tried 29 different usernames.

**fail2ban only catches attackers in a hurry.** Bursty attackers were banned, then came back when each ban ran out: 117.72.158.83 was banned 10 times. Slow ones never reached the limit:

| Address | Attempts fail2ban saw | Most in 10 minutes | Bans |
|---|---|---|---|
| 164.30.7.153 | 165 | 1 | 0 |
| 2.57.121.112 | 165 | 2 | 0 |
| 2.57.121.25 | 142 | 1 | 0 |

164.30.7.153 kept coming back all week, with a median gap of 38 minutes between tries.

| Detection | MITRE ATT&CK | Rule | Result |
|---|---|---|---|
| Slow SSH brute force | T1110, Brute Force | 20 or more attempts from one address in a day, over 6 or more different hours | 29 address-days across 10 addresses, none ever banned by fail2ban |
| Login after attacks | T1078, Valid Accounts | 5 or more attacks from one address, then a login from it | Nothing on my real log. On a made-up log it flags the one attacker that gets in. Nothing else. |

Splunk Free has no alerts, so both are saved searches. On a SIEM they would run on a schedule.

These two screenshots show my first count, like the PDF.

<img src="screenshots/07-dashboard.png" alt="The Splunk dashboard: attacks by kind, top attacking addresses, top usernames and attacks by hour" width="100%">

<img src="screenshots/10-most-attempts-in-10-minutes.png" alt="Splunk search: the most attempts each address made in any 10-minute window" width="100%">

## What I would change

- **Turn on fail2ban's aggressive mode**, so it counts the real-username lines too. I would test it against the real log first with `fail2ban-regex /var/log/auth.log "sshd[mode=aggressive]"`, then add my own address to `ignoreip` so I cannot ban myself.
- **Make repeat bans longer** with `bantime.increment = true`.
- **Add a second jail with a day-long window**, such as 20 failures in a day, to catch the slow attackers. My T1110 detection uses the same idea.
- **Shorten the login grace time** from 120 seconds to 30. A key login does not need more.

## What I would not trust

- **This is one week of one server.** A month could look different.
- **I first missed three of the four ways sshd logs a failed real-username attempt.** Reviews of my code found 415 lines I was not counting. Every figure here includes them, but the PDF and screenshots do not.
- **My own failed logins would count as attacks.** None came from my address this week.
- **The login-after-attacks detection only checks that a login came after the first attack**, not after the fifth.
- **Times are UTC because my server logs in UTC.** `ssh_report.py` does not read timezone offsets.

The full write-up, with every figure and limit, is in [REPORT.md](REPORT.md). Every Splunk search is in [splunk/searches.spl](splunk/searches.spl). The searches as I ran them, on the first count, are in [screenshots/](screenshots/).

## How I did it

1. Copied `auth.log` and `fail2ban.log` off the server.
2. Wrote `ssh_report.py` to count attacks by kind, address, username and hour, using the standard library only.
3. Loaded both logs into Splunk Free and rebuilt the same counts in SPL, so each tool checked the other.
4. Matched every attacking address against fail2ban's bans and measured each address's busiest 10-minute window.
5. Wrote the two detections and a made-up break-in log to prove the second one fires.

## Running it

```
python ssh_report.py path/to/auth.log
```

With no path it reads `auth.log` next to the script. It needs Python 3 and nothing else (on Ubuntu the command may be `python3`).

`test-logs/` holds a broken log and an empty one, to show it copes with junk lines, a bad timestamp and no data. An attack line with a bad time still counts in the totals; it is only left out of the hourly chart. It also holds `breakin.log`, a made-up log in which one attacker gets in, so the Splunk login-after-attacks detection has something to find. The addresses in all three are documentation addresses, not real ones.

Run the tests with `python -m pytest`. They need pytest.

The raw logs from my server are not in this repo: they hold my own address and username.
