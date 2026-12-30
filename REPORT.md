# What a week of SSH attacks on my server showed

## In short

I took the SSH log from my own Ubuntu server and investigated it the way a SOC analyst would: Python first, then Splunk. I correlated it with fail2ban's log, then wrote two detections.

Over about 6 days, 521 different IP addresses made 6,901 attempts to get in. Nobody did. The server only accepts keys, so there was never a password to guess.

fail2ban banned 30 of those 521 addresses. It never noticed most of the attackers who went after real usernames, or the ones who tried slowly. One of my two detections catches exactly those.

## What I looked at

- `/var/log/auth.log` from my server, 13 December 00:04 to 19 December 10:24 (UTC). That is 35,598 lines.
- `/var/log/fail2ban.log` for the same days, 3,185 lines.
- The running SSH config, read with `sudo sshd -T`.
- fail2ban's settings, read with `fail2ban-client get`.

The raw logs are not in this repo: they hold my own address and username. Every number below comes from them.

The screenshots and the Splunk export were taken before I found three sshd phrases I was not counting (see the end of this report). So they show my first totals: 6,486 attempts from 410 addresses, 3,524 of them on real usernames, 3,501 on root and 25 addresses banned. On those first totals `ssh_report.py` and Splunk agreed exactly. The text uses the corrected totals from `ssh_report.py`. I re-ran the totals in Splunk with the corrected searches (search 12 in `splunk/searches.spl`) and it agrees exactly: 6,901 attempts, 2,962 unknown usernames, 3,939 real usernames, 521 attacking addresses and 30 banned. The screenshot is [`screenshots/11-corrected-totals.png`](screenshots/11-corrected-totals.png). The top 10 addresses, both detection results and the fail2ban timing table are the same either way. The hourly chart's peak moved from 03:00 (392) to 09:00 (416).

## What the attackers did

![The dashboard](screenshots/07-dashboard.png)

There were two kinds of attempt:

- **2,962 with a username that does not exist** (`Invalid user`). The most common were admin (364), ubuntu (284) and user (175). 30 sent an empty username.
- **3,939 with a username that does exist but no valid key.** sshd ends these with one of four phrases before `authenticating user`: `Connection closed by`, `Disconnected from`, `Connection reset by`, or `Disconnecting` when the attacker hit the try limit. 3,916 of those were root.

The 10 busiest addresses made 1,696 of the 6,901 attempts (25%). I looked each one up on AbuseIPDB:

- All 10 had a 100% abuse score. Every one was already reported for SSH brute force.
- 7 of the 10 are rented hosting servers.
- 4 of them (554 attempts) look tied to one hosting operator: three sit on the same network (AS47890) while the fourth shares a domain with one of them.

![Top attacking IPs with AbuseIPDB data](screenshots/04-top-attacking-ips.png)

The busiest hour was 09:00 UTC (416 attempts) and the quietest was 19:00 (153). Bots run all day, so the shape shows when particular botnets were busy.

The attackers also worked in two different styles. Some tried a single username: 171.253.169.139 tried root 326 times and nothing else. Others rotated through lists: 2.57.121.112 tried 87 different usernames over the week.

## Who logged in

There were 10 successful logins, all with a key, all as me, all from my own address. That address never appears in any attack line.

## What kept them out

- **Keys only.** `passwordauthentication no` and `kbdinteractiveauthentication no`. There is not one `Failed password` or `Accepted password` line in the log. Attackers drop out before any password stage.
- **Root login refused.** `permitrootlogin no`, so the 3,916 root attempts could not have worked even with a key.
- **Per-source penalties.** Newer OpenSSH slows down an address that misbehaves. It did this 7,716 times for connecting without trying to log in. It did it 552 times for taking longer than the 120-second login grace time. I did not set this up: it is on by default.
- **Short limits.** Three tries per connection (`maxauthtries 3`) and 120 seconds to log in.

## Where fail2ban fell short

fail2ban is set to ban an address for 10 minutes after 5 failures within 10 minutes. Over the week it made 93 bans, covering 30 of the 521 attacking addresses.

![Attacks against fail2ban bans](screenshots/08-attacks-vs-fail2ban-bans.png)

I found three gaps.

**It ignores real usernames with no key.** In its default mode, fail2ban's SSH filter only counts a real-username attempt when it hits the try limit. It ignored the other three endings all week. So three of the top 10 attackers were seen 0 times and banned 0 times: 171.253.169.139 (326 attempts), 195.49.16.28 (301) and 82.165.251.107 (127). 267 addresses only ever tried real usernames and closed or dropped the connection. fail2ban saw none of them.

**Slow attackers never reach the limit.** I counted the most attempts fail2ban saw from each address inside any 10-minute window:

| Address | Attempts fail2ban saw | Most in 10 minutes | Bans |
|---|---|---|---|
| 164.30.7.153 | 165 | 1 | 0 |
| 2.57.121.112 | 165 | 2 | 0 |
| 2.57.121.25 | 142 | 1 | 0 |

164.30.7.153 kept coming back all week, with a median gap of 38 minutes between tries. It never needed to stop. 30 addresses peaked at exactly 4 in 10 minutes, one under the limit. That may be deliberate pacing, but I cannot prove it from one week.

![Most attempts in 10 minutes](screenshots/10-most-attempts-in-10-minutes.png)

**A 10-minute ban is only a pause.** The bursty attackers were caught: 93.123.109.181 was banned 8 times and 117.72.158.83 10 times. Each time they waited out the ban and came back.

## Two detections

Splunk Free has no alerts, so these are saved searches. On a paid Splunk or any SIEM they would run on a schedule. The full searches are in [`splunk/searches.spl`](splunk/searches.spl).

**Slow SSH brute force (MITRE ATT&CK T1110, Brute Force).** This flags an address that makes 20 or more attempts in a day, spread over 6 or more different hours. On my week it found 29 address-days across 10 addresses. These were the slow attackers fail2ban missed. It did not flag the bursty ones fail2ban had already banned, so it adds to fail2ban rather than repeating it.

**Login after attacks (MITRE ATT&CK T1078, Valid Accounts).** This flags an address that attacked 5 or more times and later logged in. That would mean an attacker found a working account. On my real log it finds nothing. To prove it works, I wrote a made-up log, [`test-logs/breakin.log`](test-logs/breakin.log), using documentation addresses: 203.0.113.50 attacks 6 times, then logs in as `deploy`. Splunk flags that address and nothing else.

Both results are in the Splunk export, [`splunk/dashboard-export.pdf`](splunk/dashboard-export.pdf).

## What I would change

- **Turn on fail2ban's aggressive mode** for SSH, so it counts the real-username lines too. I would test the filter against the real log first with `fail2ban-regex /var/log/auth.log "sshd[mode=aggressive]"`, then add my own address to `ignoreip` before switching it on, so I cannot ban myself.
- **Make repeat bans longer.** `bantime.increment = true` makes each ban longer than the last, so a returning attacker stays out for longer each time.
- **Use a longer window for slow attackers.** A second jail that bans after, say, 20 failures in a day would catch the slow addresses the 10-minute window lets through. My T1110 detection uses the same idea.
- **Shorten the login grace time.** 120 seconds is generous for a key login. 30 would do.

## What I would not trust

- **The AbuseIPDB figures were copied by hand** from its public pages on 19 December. They are in `top-ips-abuseipdb.csv`. Scores and report counts change daily.
- **This is one week of one server.** The pacing and the hourly shape could look different over a month.
- **The log starts at 00:04 and ends at 10:24.** Hours 00 to 10 cover 7 days and the rest cover 6, which makes mornings look about 17% busier. The gap holds per day too: 09:00 averaged 59 attempts a day, 19:00 about 26.
- **Times are labelled UTC** because my server logs in UTC. `ssh_report.py` does not read timezone offsets, so a log from a server in another zone would be labelled wrong.
- **The login-after-attacks detection only checks that a login came after the first attack**, not after the fifth.
- **Splunk shows times in my profile's timezone**, which matches UTC in December but would be an hour out in summer.
- **I first missed three of the four real-username phrases.** Reviews of my code found 415 `Disconnected from`, `Connection reset by` and `Disconnecting` lines that I was not counting, so my first totals were 6,486 attempts from 410 addresses. Every figure here includes them. Since then `ssh_report.py` lists every sshd line it has no pattern for, so a missed kind of line shows up. On this log it flags 20 lines: 19 protocol errors, dropped connections and penalty notices, plus one failed key login on root. The same connection also logged `Connection closed by`, so that attempt is already counted. I first wrote that the true total was one higher than 6,901, which was wrong.
- **I first wrote that fail2ban never saw 265 addresses.** The right number is 267. 160 of them only ever closed the connection and 105 only ever disconnected, which I added up. Two did both and were left out. `figures.py` found it.
- **`figures.json` holds the log figures only.** The first-count totals, the AbuseIPDB figures (including the 554 attempts from one operator) and the server settings are not in it. Neither are the split of the 20 lines with no pattern or the 160 and 105 above.
- **`fail2ban.log` runs an hour past `auth.log`.** Its last line is 11:27 on the 19th, so fail2ban saw 165 attempts from 164.30.7.153 while `auth.log` holds 164. Splunk and `figures.py` both count the whole log.
- **The number check covers the README and the infographic, not this report.** A wrong number here would not fail a test.
- **The weekly report trusts my key when it is used from my address.** Someone on my own network with my key would look like me. Any other login gets a warning.
- **The weekly report is up to a week late.** It reads finished weeks, so a login on a Monday shows up the next Sunday. An intruder who became root could delete their own login lines before then, so a quiet report does not prove nobody got in.
- **Python and Splunk treat undated lines differently.** Older Ubuntu logs have no year in the time. Splunk guesses one. `figures.py` leaves both detections unchecked and says so. It refuses a log where no line has a year. My log has none of these lines.
- **My own failed logins would count as attacks.** A typo in my username would look like any other attempt. In this week none came from my address.
