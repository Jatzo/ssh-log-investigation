# ssh-log-investigation

SSH log investigation: a week of attacks on my own server!

`ssh_report.py` reads an Ubuntu `auth.log` and reports who tried to get in, which usernames they tried, at what hour, and the signs that the server's defences worked.

## Running it

```
python ssh_report.py path/to/auth.log
```

With no path it reads `auth.log` next to the script. It needs Python 3 and nothing else (on Ubuntu the command may be `python3`).

`test-logs/` holds a broken log and an empty one, to show it copes with junk lines, a bad timestamp and no data. An attack line with a bad time still counts in the totals; it is only left out of the hourly chart. The addresses in them are documentation addresses, not real ones.

Run the tests with `python -m pytest`. They need pytest.

The raw log from my server is not in this repo: it holds my own address and username.
