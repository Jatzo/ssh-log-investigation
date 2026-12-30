# ssh-log-investigation

SSH log investigation: a week of attacks on my own server!

**Goal:** find out who attacks my SSH server, whether my hardening holds and what fail2ban misses.

I run a small Ubuntu server with SSH open to the internet. For one week, 13 to 19 December 2026, I took its `auth.log` and `fail2ban.log` and investigated them the way a SOC analyst would: parsed them in Python, searched them in Splunk, checked them against fail2ban and wrote two detections mapped to MITRE ATT&CK.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/infographic-dark.svg">
  <img src="images/infographic-light.svg" alt="Infographic: 6,901 SSH attempts from 521 addresses in a week, nobody got in. Attacks by kind, by hour and by username, what kept them out, where fail2ban fell short and the two detections.">
</picture>

The Splunk dashboard and detection results are in [the Splunk export (PDF)](splunk/dashboard-export.pdf). **The export shows my first count: 6,486 attempts from 410 addresses.** I later found three more ways sshd logs a failed real-username attempt, which brought the totals to the figures here. I re-ran the totals in Splunk with the corrected searches and it agrees exactly:

<img src="screenshots/11-corrected-totals.png" alt="Splunk search with the corrected patterns: 6,901 total attempts, 2,962 unknown username, 3,939 real username, 521 attacking addresses, 30 banned" width="100%">

## In short

- **6,901 attempts from 521 addresses in a week. Nobody got in.** Every login was one of mine, with a key.
- **2,962 used a username that does not exist. 3,939 used a real one. 3,916 of those were root.** The server refuses root, so those could never have worked.
- **fail2ban banned 30 of the 521 addresses.** In its default mode it ignored most real-username attempts, so it never saw 267 addresses. Slow attackers stayed under its limit all week.
- **I wrote two detections for what it missed**, one for slow brute force and one for a login after attacks.

## Setup

- **Server:** a small Ubuntu server with OpenSSH open to the internet on port 22.
- **Defences:** keys-only SSH, root login off, fail2ban and UFW (details below).
- **Log sources:** `/var/log/auth.log` (35,598 lines) and `/var/log/fail2ban.log`, 13 to 19 December 2026.
- **Tools:** Python 3 (standard library only) and Splunk Free on my PC.

```mermaid
flowchart LR
    A[Ubuntu server<br>OpenSSH, fail2ban, UFW] -->|collect.py<br>every Sunday| B[auth.log<br>fail2ban.log]
    B --> I[weekly.py<br>private report]
    B --> C[ssh_report.py, figures.py<br>Python]
    B --> D[Splunk Free<br>SPL searches]
    C --> E[figures.json]
    E --> H[Infographic and<br>README number check]
    C --> F[Two detections<br>T1110, T1078]
    D --> F
    D --> G[Totals checked by hand<br>against Python]
    E --> G
```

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

## What I did

1. Copied `auth.log` and `fail2ban.log` off the server.
2. Wrote `ssh_report.py` to count attacks by kind, address, username and hour, using the standard library only:

   ```
   python ssh_report.py auth.log
   ```

3. Loaded both logs into Splunk Free and rebuilt the same counts in SPL, so each tool checked the other. Every search is in [splunk/searches.spl](splunk/searches.spl).
4. Matched every attacking address against fail2ban's bans and measured each address's busiest 10-minute window.
5. Wrote the two detections and a made-up break-in log to prove the second one fires.
6. Made the script list every sshd line it has no pattern for. My first count missed 415 real-username attempts because sshd logs them in four different ways and I only knew one. Nothing warned me. Now a kind of line it does not know is printed at the end of the report, by its first two words with names and addresses hidden, instead of going quietly uncounted.

   On the real log it flags 20 lines. Nineteen are protocol errors, dropped connections and penalty notices, not login attempts. One is a failed key login on root, but the same connection also logged `Connection closed by`, so it is already counted.
7. Wrote `figures.py`, one command that works out the log figures on this page and writes them to [figures.json](figures.json):

   ```
   python figures.py auth.log fail2ban.log
   ```

   It uses the same rules as my Splunk searches. On this week's logs the totals match Splunk, which I checked by hand. The script does not compare them itself, so new logs would need the same check. It also caught a mistake in this write-up. I had written that fail2ban never saw 265 addresses. The right number is 267: I had added up two groups and missed the two addresses that belonged to both.
8. Wrote `infographic.py`, which draws the picture at the top of this page from the figures file. About a third of its numbers used to be typed in by hand. It refuses to draw if the figures show that an attacker got in, because the headline says nobody did.
9. Added a test for this page. Every number in digits here, outside the code and log samples, must match the figures file or be on a short list of numbers that do not come from the logs, such as settings. A wrong number, an old one or a new one that nobody has listed fails the test.
10. Wrote `collect.py`, which fetches the logs from the server over SSH. `schedule.ps1` sets my PC to do it every Sunday. The server starts new logs each week and keeps the last four, so the first run brought back a month. Each week gets its own folder and its own figures file. I run it on my PC so that nothing new is installed on a server that is under attack.
11. Wrote `weekly.py`, which opens a report on my PC after each fetch. The first thing it answers is whether every login was mine. I give it a list of my own keys and addresses. A login has to match both or it gets a warning, so a stolen key shows up even if it works at the first try. A warning comes back every week until I mark that login as dealt with.

    This is the report on made-up logs in which a stranger gets in. My real one stays private:

    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="images/weekly-report-dark.png">
      <img src="images/weekly-report-light.png" alt="The weekly report on made-up logs. The heading says to check these logins. Below it, a warning names a login from an address and a key that are not on the known list, then a table compares each week." width="100%">
    </picture>

These are the lines that matter. My hostname is replaced with `server`:

```
2026-12-13T00:56:32.912457+00:00 server sshd-session[3605004]: Invalid user ubuntu from 164.30.7.153 port 54178
2026-12-18T09:59:34.762458+00:00 server sshd-session[81797]: Connection closed by authenticating user root 171.253.169.139 port 48180 [preauth]
2026-12-13T04:00:05.631541+00:00 server sshd-session[3615811]: Disconnecting authenticating user root 118.33.64.18 port 53176: Too many authentication failures [preauth]
2026-12-15 00:30:14,176 fail2ban.actions        [3145939]: NOTICE  [sshd] Ban 117.72.158.83
```

The first is an unknown username. The second is a real username with no key, the kind fail2ban's default filter skips. The third hit the three-try limit, the only real-username kind fail2ban counts. The fourth is a ban.

## What I found

**The attacks were constant, with a morning lean.** The busiest hour was 09:00 UTC with 416 attempts and the quietest was 19:00 with 153. The log starts and ends mid-morning, so I checked it per day too: about 59 against 26.

**A small group was busier than the rest.** The top 10 of 521 addresses made 1,696 attempts, a quarter of the week. The busiest, 171.253.169.139, made 326, all as root. 2.57.121.112 tried 87 different usernames.

**fail2ban only catches attackers in a hurry.** Bursty attackers were banned, then came back when each ban ran out: 193.47.62.152 was banned 13 times. Slow ones never reached the limit:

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

<details>
<summary>The slow brute-force detection (T1110) in SPL</summary>

```
index=* source="*auth.log"
| rex "^(?:\S+|\w{3} +\d+ \d\d:\d\d:\d\d) \S+ sshd\S*: Invalid user (?<user>.*) from (?<src_ip>\S+) port"
| rex "^(?:\S+|\w{3} +\d+ \d\d:\d\d:\d\d) \S+ sshd\S*: (?:Connection closed by|Disconnected from|Connection reset by|Disconnecting) authenticating user (?<real_user>\S+) (?<real_ip>\S+) port"
| eval ip=coalesce(src_ip, real_ip), username=coalesce(user, real_user)
| where isnotnull(ip)
| eval hour=strftime(_time, "%H")
| bin _time span=1d
| stats count AS attempts dc(hour) AS active_hours dc(username) AS usernames_tried by ip _time
| where attempts >= 20 AND active_hours >= 6
| eval day=strftime(_time, "%Y-%m-%d")
| table day ip attempts active_hours usernames_tried
| sort - attempts
```

</details>

These two screenshots show my first count, like the PDF.

<img src="screenshots/07-dashboard.png" alt="The Splunk dashboard: attacks by kind, top attacking addresses, top usernames and attacks by hour" width="100%">

<img src="screenshots/10-most-attempts-in-10-minutes.png" alt="Splunk search: the most attempts each address made in any 10-minute window" width="100%">

## What I would change

- **Turn on fail2ban's aggressive mode**, so it counts the real-username lines too. I would test it against the real log first with `fail2ban-regex /var/log/auth.log "sshd[mode=aggressive]"`, then add my own address to `ignoreip` so I cannot ban myself.
- **Make repeat bans longer** with `bantime.increment = true`.
- **Add a second jail with a day-long window**, such as 20 failures in a day, to catch the slow attackers. My T1110 detection uses the same idea.
- **Shorten the login grace time** from 120 seconds to 30. A key login does not need more.

**Limits.** This is one week of one server, so a month could look different. My own mistyped username would count as an attack, a false positive for the brute-force detection. None came from my address this week.

The full write-up, with every figure and limit, is in [REPORT.md](REPORT.md). The searches as I ran them, on the first count, are in [screenshots/](screenshots/).

## Running it

```
python ssh_report.py path/to/auth.log
```

With no path it reads `auth.log` next to the script. The last section lists any sshd lines it has no pattern for, by their first two words, so a kind of line it misses shows up instead of going quietly uncounted. It needs Python 3.11 or newer and nothing else (on Ubuntu the command may be `python3`).

`python figures.py auth.log fail2ban.log` writes the figures to `figures.json`. An address or username that has logged in is never written to that file, because it could be the owner's. It stops without writing anything if a log is missing, is the wrong kind, has no full dates, does not cover the same days as the other or has a login line it cannot read.

`python infographic.py` draws both versions of the infographic from `figures.json`. Run it after `figures.py`.

`python collect.py server` fetches every finished week the server still holds and works out the figures for each. `server` is a host in your SSH config, so no address or username is in this repo. It needs a key that works without a prompt and an account in the server's `adm` group, which can read the logs without `sudo`.

`python weekly.py server` does the same fetch, then writes `weeks/report.html` and opens it. With no server it rebuilds the report from the logs already there. List your own keys and addresses in `weeks/known.txt`, one to a line. `ssh-keygen -lf` prints a key's fingerprint:

```
SHA256:the-fingerprint  laptop
198.51.100.7            home
```

On Windows, `powershell -ExecutionPolicy Bypass -File schedule.ps1 server` makes it a weekly task. If the run fails or there is something to check, its log opens in Notepad as well.

The collected weeks are kept in `weeks/`, which is not in this repo. They do not change this page. The figures here come from the copy I took on 19 December. The collected log for that week runs on to the early hours of 20 December, so it holds 7,858 attempts.

`test-logs/` holds a broken log and an empty one, to show it copes with junk lines, a bad timestamp and no data. An attack line with a bad time still counts in the totals; it is only left out of the hourly chart. It also holds `breakin.log`, a made-up log in which one attacker gets in, so the login-after-attacks detection has something to find, in Splunk and in `figures.py`. `unknown.log` holds lines the report has no pattern for, to show they are flagged with no username or address printed. The addresses in all four are documentation addresses, not real ones.

Run the tests with `python -m pytest`. They need pytest. If a figure changes, they fail until this page and the infographic match it.

The raw logs from my server are not in this repo: they hold my own address and username.

## What I plan to automate next

Most of this investigation was done by hand: I ran the script, rebuilt the counts in Splunk, matched the attacking addresses against fail2ban's bans and copied the figures into this page. I am automating it in stages, one at a time, so each step is tested before the next starts.

**Stages 1 to 5 of 6 are done.**

- [x] **Stage 1, done.** **Flag lines the report cannot read.** The report lists every sshd line it has no pattern for, so a missed kind of attack shows up instead of going uncounted.
- [x] **Stage 2, done.** **One command for every figure.** `figures.py` does the fail2ban matching, the 10-minute windows and both detections, then writes the figures to one file.
- [x] **Stage 3, done.** **Check the page against that file.** `infographic.py` draws the infographic from the figures file. A test fails if a number in this README does not match it.
- [x] **Stage 4, done.** **Collect the logs on a schedule.** A scheduled task on my PC runs every Sunday. It fetches each finished week, works out its figures and tells me if anything fails.
- [x] **Stage 5, done.** **A weekly report.** `weekly.py` opens a page after each fetch with the attacks so far and any login I should check. It stays on my PC, because it can name my own address.
- [ ] **Stage 6.** **A live SIEM, maybe.** Wazuh or Elastic, for alerts as attacks happen instead of once a week. Only if the weekly report shows it would be worth it.
