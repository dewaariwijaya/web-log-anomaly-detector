# web-log-anomaly-detector

Parse your own Apache/Nginx access log and flag the traffic patterns a site
owner actually wants to notice: scanner user-agents, bursts of 404s (path
probing), bursts of 401/403s (login probing), suspicious paths such as
`/.env` and `/.git/`, unusual HTTP methods, and very high request rates
from a single address.

Everything runs locally. The tool makes no network connections and never
sends your log anywhere — important, because access logs contain your
visitors' IP addresses.

## What it checks

- **Scanner user-agents** — sqlmap, nikto, nmap, masscan, zgrab, gobuster,
  hydra, nuclei, wpscan, nessus and friends (high severity), plus scripted
  clients such as `python-requests`, `curl` and `wget` (low severity —
  often your own health checks).
- **404 bursts** — 10 or more "not found" responses from one address inside
  10 minutes usually means someone is fuzzing for hidden paths.
- **401/403 bursts** — repeated refused logins from one address.
- **Suspicious paths** — exposed-secret probes (`/.env`, `/.git/`, `/.aws/`),
  path traversal (`../`), SQL-injection and XSS probes, WordPress and
  phpMyAdmin probing, downloadable backup/database files, admin-like paths.
  Paths are percent-decoded before matching, so `%2e%2e%2f` does not slip by.
- **Unusual methods** — TRACE, CONNECT, PROPFIND, PUT, DELETE.
- **High request rate** — 300 or more requests from one address inside the
  window (tunable).

It also prints a small summary: requests parsed, unique IPs, period, status
code counts, and the top IP addresses and paths.

## Usage

No installation needed — Python 3.10+ standard library only.

```bash
# Analyse your real log (Apache/Nginx common or combined format)
python3 web_log_anomaly_detector.py /var/log/nginx/access.log

# Built-in samples (probing traffic / normal traffic)
python3 web_log_anomaly_detector.py --sample
python3 web_log_anomaly_detector.py --sample-clean

# Bundled sample files, JSON output, stdin
python3 web_log_anomaly_detector.py samples/sample_access.log
python3 web_log_anomaly_detector.py --sample --json
zcat access.log.gz | python3 web_log_anomaly_detector.py -

# Tune the burst detection
python3 web_log_anomaly_detector.py access.log --burst-threshold 20 --window-minutes 5
```

Exit codes: `0` = no findings, `1` = findings, `2` = usage or file error —
so it drops neatly into a cron job or CI check.

## Example run

`python3 web_log_anomaly_detector.py --sample` (exit code 1):

```text
Web log anomaly report: built-in sample (probing traffic)
  Parsed 15 requests from 3 unique IP addresses
  Period: 2026-12-24T07:58:01+09:00 to 2026-12-24T08:05:30+09:00
  Status codes: 200 x3, 403 x1, 404 x10, 405 x1
  Top IP addresses: 203.0.113.7 (11), 198.51.100.23 (3), 192.0.2.55 (1)
  Top paths: / (2), /style.css (1), /.env (1), /.git/config (1), /wp-login.php (1)

Findings: 12 findings (6 high, 4 medium, 2 low)
  [HIGH] 404 burst: 203.0.113.7: 10 404 (not found) responses within 10 minutes starting 2026-12-24 08:01:10 +0900 (10 in the whole log)
  [HIGH] scanner user-agent: 192.0.2.55: 1 request(s) with a web server scanner user-agent (nikto)
  [HIGH] scanner user-agent: 203.0.113.7: 11 request(s) with a SQL injection scanner user-agent (sqlmap)
  [HIGH] suspicious path: 203.0.113.7: 1 request(s) - path traversal attempt (../); e.g. /..%2f..%2fetc/passwd (403 x1)
  [HIGH] suspicious path: 203.0.113.7: 1 request(s) - probe for an exposed .env file (often holds secrets); e.g. /.env (404 x1)
  [HIGH] suspicious path: 203.0.113.7: 1 request(s) - probe for an exposed .git directory (source code leak); e.g. /.git/config (404 x1)
  [MEDIUM] suspicious path: 203.0.113.7: 1 request(s) - WordPress login / XML-RPC probing; e.g. /wp-login.php (404 x1)
  [MEDIUM] suspicious path: 203.0.113.7: 1 request(s) - database admin panel probing; e.g. /phpmyadmin/ (404 x1)
  [MEDIUM] suspicious path: 203.0.113.7: 2 request(s) - probe for downloadable backup/database files; e.g. /backup.zip (404 x2)
  [MEDIUM] unusual method: 192.0.2.55: 1 TRACE request(s) - TRACE can be abused for cross-site tracing (XST)
  [LOW] suspicious path: 203.0.113.7: 1 request(s) - PHP file requested (worth a look on a non-PHP site); e.g. /config.php (404 x1)
  [LOW] suspicious path: 203.0.113.7: 1 request(s) - admin-like path requested; e.g. /admin (404 x1)

A finding is a prompt to look closer, not proof of a break-in. Check whether the flagged requests succeeded (2xx) and whether the address is one you recognise (your own testing, a health check, a search crawler).
```

(The sample IPs are from the RFC 5737 documentation ranges — they are not
real visitors.)

## Reading the results

A finding is a prompt to look closer, not proof of a break-in. Internet-wide
scanners probe every public server constantly; what matters is whether a
probe **succeeded** (a 2xx status on `/.env` is an emergency; a 404 is the
system working as intended) and whether the address is one you recognise —
your own testing, an uptime checker, or a search crawler will happily
trigger the low-severity rules.

## Authorised use only

Use this tool only on logs from servers you own or are authorised to
administer. Access logs contain personal data (visitor IP addresses, the
pages they viewed); handle them accordingly and do not share them casually.
This is a defensive, educational tool: it reads a log file you already have
and reports patterns in it. It does not scan, probe, or attack anything.

## License

MIT — see [LICENSE](LICENSE).
