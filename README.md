# ssh-log-investigation

SSH log investigation: a week of attacks on my own server!

`ssh_report.py` reads an Ubuntu `auth.log` and reports who tried to get in, which usernames they tried, at what hour, and the signs that the server's defences worked.

## Running it

```
python ssh_report.py path/to/auth.log
```

With no path it reads `auth.log` next to the script. It needs Python 3 and nothing else (on Ubuntu the command may be `python3`).

`test-logs/` holds a broken log and an empty one, to show it copes with junk lines, a bad timestamp and no data. An attack line with a bad time still counts in the totals; it is only left out of the hourly chart. It also holds `breakin.log`, a made-up log in which one attacker gets in, so the Splunk login-after-attacks detection has something to find. The addresses in all three are documentation addresses, not real ones.

## The investigation

`REPORT.md` is the write-up: what the attackers did, what kept them out, where fail2ban fell short and two detections mapped to MITRE ATT&CK.

- `splunk/searches.spl` holds every Splunk search behind it.
- `splunk/dashboard-export.pdf` is the dashboard and detection results, exported from Splunk.
- `screenshots/` holds the searches as I ran them. The two detection results are in the PDF.

Run the tests with `python -m pytest`. They need pytest.

The raw log from my server is not in this repo: it holds my own address and username.
