#!/usr/bin/env python3
"""Web log anomaly detector.

Parses your own Apache/Nginx access log (common or combined log format)
and flags the patterns a site owner usually wants to notice:

  * known scanner / attack-tool user-agents (sqlmap, nikto, nmap, ...)
  * bursts of 404 responses from one address (path probing / fuzzing)
  * bursts of 401/403 responses from one address (login probing)
  * suspicious request paths (/.env, /.git/, traversal, SQLi/XSS probes)
  * unusual HTTP methods (TRACE, CONNECT, ...)
  * very high request rates from a single address

Everything runs locally. The tool makes no network connections and never
sends your log anywhere. Access logs contain visitor IP addresses, so keep
them private and only analyse logs from servers you own or are authorised
to administer.

Exit codes: 0 = no findings, 1 = findings, 2 = usage / file error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import unquote

# Combined log format:
#   203.0.113.7 - frank [10/Dec/2026:13:55:36 +0900] "GET /index.html HTTP/1.1"
#   200 2326 "https://example.com/" "Mozilla/5.0 ..."
# Common log format stops after the byte count.
LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>[^"]*?) HTTP/[\d.]+" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?\s*$'
)

TIME_FORMATS = ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S")

# User-agent substrings (lowercase) that identify known scanning or
# attack tools. A normal browser never sends these.
SCANNER_UA = {
    "sqlmap": "SQL injection scanner",
    "nikto": "web server scanner",
    "nmap": "network scanner (Nmap scripting engine)",
    "masscan": "internet-wide port scanner",
    "zgrab": "internet-wide scanner",
    "gobuster": "directory brute-forcer",
    "dirbuster": "directory brute-forcer",
    "dirb": "directory brute-forcer",
    "hydra": "login brute-forcer",
    "nuclei": "vulnerability scanner",
    "wpscan": "WordPress scanner",
    "nessus": "vulnerability scanner",
    "openvas": "vulnerability scanner",
    "acunetix": "vulnerability scanner",
    "netsparker": "vulnerability scanner",
    "metasploit": "exploitation framework",
    "python-requests": "scripted HTTP client (not a browser)",
    "go-http-client": "scripted HTTP client (not a browser)",
    "libwww-perl": "scripted HTTP client (not a browser)",
    "curl/": "command-line HTTP client (not a browser)",
    "wget/": "command-line HTTP client (not a browser)",
}

# Scripted clients are common and often harmless (health checks, your own
# scripts), so they are reported at low severity; real attack tools are high.
SCRIPTED_UA = {"python-requests", "go-http-client", "libwww-perl",
               "curl/", "wget/"}

# (pattern, severity, explanation). Patterns are matched against the
# percent-decoded, lowercased request path (query string included).
SUSPICIOUS_PATHS = [
    (r"/\.env(\.|$|\?)", "high",
     "probe for an exposed .env file (often holds secrets)"),
    (r"/\.git(/|$)", "high",
     "probe for an exposed .git directory (source code leak)"),
    (r"/\.aws(/|$)|/\.ssh(/|$)", "high",
     "probe for exposed cloud/SSH credential files"),
    (r"\.\./|\.\.\\|%2e%2e", "high",
     "path traversal attempt (../)"),
    (r"/etc/passwd|/etc/shadow|win\.ini|boot\.ini", "high",
     "probe for operating-system credential files"),
    (r"union(\s|\+|%20)+select|'\s*or\s+'?1'?\s*=\s*'?1", "high",
     "SQL injection probe in the request"),
    (r"<script|%3cscript|javascript:", "medium",
     "cross-site scripting (XSS) probe in the request"),
    (r"/wp-login\.php|/xmlrpc\.php", "medium",
     "WordPress login / XML-RPC probing"),
    (r"/wp-admin(/|$)", "low",
     "WordPress admin area requested"),
    (r"phpmyadmin|/pma(/|$)|adminer", "medium",
     "database admin panel probing"),
    (r"\.(sql|bak|backup|zip|tar|gz)(\?|$)", "medium",
     "probe for downloadable backup/database files"),
    (r"/actuator(/|$)|/\.well-known/security\.txt", "low",
     "framework diagnostics or security.txt requested"),
    (r"/(admin|administrator|manager|console)(/|\?|$)", "low",
     "admin-like path requested"),
    (r"\.php(\?|$)", "low",
     "PHP file requested (worth a look on a non-PHP site)"),
]

UNUSUAL_METHODS = {
    "TRACE": "TRACE can be abused for cross-site tracing (XST)",
    "TRACK": "TRACK is a rarely used TRACE variant",
    "CONNECT": "CONNECT suggests someone is testing your server as a proxy",
    "PROPFIND": "WebDAV method; only expected if you run WebDAV",
    "PUT": "PUT uploads content; only expected on an upload endpoint",
    "DELETE": "DELETE removes content; only expected on a REST API",
}

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def parse_time(raw: str) -> datetime | None:
    for fmt in TIME_FORMATS:
        try:
            return datetime.strptime(raw, fmt)
        except ValueError:
            continue
    return None


def parse_lines(lines: list[str]) -> tuple[list[dict], int]:
    """Return (entries, unparsed_count). Blank lines are ignored."""
    entries: list[dict] = []
    unparsed = 0
    for line in lines:
        line = line.rstrip("\n")
        if not line.strip():
            continue
        match = LOG_RE.match(line)
        if not match:
            unparsed += 1
            continue
        data = match.groupdict()
        entries.append({
            "ip": data["ip"],
            "user": data["user"],
            "time": parse_time(data["time"]),
            "method": data["method"],
            "path": data["path"],
            "status": int(data["status"]),
            "bytes": 0 if data["bytes"] == "-" else int(data["bytes"]),
            "referer": data.get("referer") or "-",
            "ua": data.get("ua") or "-",
        })
    return entries, unparsed


def burst_findings(entries, status_set, threshold, window, kind, unit,
                   severity):
    """Flag IPs with >= threshold responses of status_set inside any window."""
    by_ip: dict[str, list[datetime]] = defaultdict(list)
    for entry in entries:
        if entry["status"] in status_set and entry["time"] is not None:
            by_ip[entry["ip"]].append(entry["time"])

    findings = []
    for ip, times in by_ip.items():
        times.sort()
        worst = 0
        worst_start = None
        left = 0
        for right, moment in enumerate(times):
            while moment - times[left] > window:
                left += 1
            count = right - left + 1
            if count > worst:
                worst = count
                worst_start = times[left]
        if worst >= threshold:
            findings.append({
                "severity": severity,
                "kind": kind,
                "detail": (
                    f"{ip}: {worst} {unit} within "
                    f"{int(window.total_seconds() // 60)} minutes "
                    f"starting {worst_start:%Y-%m-%d %H:%M:%S %z} "
                    f"({len(times)} in the whole log)"
                ),
            })
    return findings


def analyse(entries, threshold_404, window_minutes, rate_threshold):
    window = timedelta(minutes=window_minutes)
    findings: list[dict] = []

    # --- scanner / scripted user-agents, grouped by (tool, ip) ---
    ua_hits: Counter = Counter()
    for entry in entries:
        ua_lower = entry["ua"].lower()
        for needle, description in SCANNER_UA.items():
            if needle in ua_lower:
                ua_hits[(needle, description, entry["ip"])] += 1
                break
    for (needle, description, ip), count in sorted(ua_hits.items()):
        findings.append({
            "severity": "low" if needle in SCRIPTED_UA else "high",
            "kind": "scanner user-agent",
            "detail": (f"{ip}: {count} request(s) with a {description} "
                       f"user-agent ({needle})"),
        })

    # --- suspicious paths, grouped by (explanation, ip) with an example ---
    path_hits: dict[tuple[str, str, str], dict] = {}
    for entry in entries:
        decoded = unquote(entry["path"]).lower()
        for pattern, severity, explanation in SUSPICIOUS_PATHS:
            if re.search(pattern, decoded):
                key = (explanation, severity, entry["ip"])
                hit = path_hits.setdefault(
                    key, {"count": 0, "example": entry["path"],
                          "statuses": Counter()})
                hit["count"] += 1
                hit["statuses"][entry["status"]] += 1
                break
    for (explanation, severity, ip), hit in sorted(path_hits.items()):
        statuses = ", ".join(
            f"{status} x{count}"
            for status, count in sorted(hit["statuses"].items()))
        findings.append({
            "severity": severity,
            "kind": "suspicious path",
            "detail": (f"{ip}: {hit['count']} request(s) - {explanation}; "
                       f"e.g. {hit['example']} ({statuses})"),
        })

    # --- unusual methods ---
    method_hits: Counter = Counter()
    for entry in entries:
        if entry["method"] in UNUSUAL_METHODS:
            method_hits[(entry["method"], entry["ip"])] += 1
    for (method, ip), count in sorted(method_hits.items()):
        findings.append({
            "severity": "medium" if method in ("TRACE", "CONNECT") else "low",
            "kind": "unusual method",
            "detail": (f"{ip}: {count} {method} request(s) - "
                       f"{UNUSUAL_METHODS[method]}"),
        })

    # --- bursts ---
    findings += burst_findings(
        entries, {404}, threshold_404, window,
        "404 burst", "404 (not found) responses", "high")
    findings += burst_findings(
        entries, {401, 403}, threshold_404, window,
        "401/403 burst", "401/403 (auth refused) responses", "medium")

    # --- very high request rate from one address ---
    findings += burst_findings(
        entries, set(range(100, 600)), rate_threshold, window,
        "high request rate", "requests", "medium")

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]],
                                 f["kind"], f["detail"]))
    return findings


def summarise(entries, unparsed, top_n):
    status_counts = Counter(entry["status"] for entry in entries)
    times = [e["time"] for e in entries if e["time"] is not None]
    return {
        "parsed_lines": len(entries),
        "unparsed_lines": unparsed,
        "unique_ips": len({e["ip"] for e in entries}),
        "first_request": (min(times).isoformat() if times else None),
        "last_request": (max(times).isoformat() if times else None),
        "status_counts": {str(s): c for s, c in sorted(status_counts.items())},
        "top_ips": Counter(e["ip"] for e in entries).most_common(top_n),
        "top_paths": Counter(
            e["path"].split("?")[0] for e in entries).most_common(top_n),
        "top_user_agents": Counter(
            e["ua"] for e in entries).most_common(top_n),
    }


def plural(count: int, word: str) -> str:
    if count == 1:
        return f"{count} {word}"
    if word.endswith(("s", "x", "ch", "sh")):
        return f"{count} {word}es"
    return f"{count} {word}s"


def print_report(source, summary, findings, top_n):
    print(f"Web log anomaly report: {source}")
    print(f"  Parsed {plural(summary['parsed_lines'], 'request')} from "
          f"{plural(summary['unique_ips'], 'unique IP address')}"
          + (f"; {plural(summary['unparsed_lines'], 'line')} did not match "
             f"the common/combined log format"
             if summary["unparsed_lines"] else ""))
    if summary["first_request"]:
        print(f"  Period: {summary['first_request']} to "
              f"{summary['last_request']}")
    statuses = ", ".join(f"{s} x{c}"
                         for s, c in summary["status_counts"].items())
    print(f"  Status codes: {statuses or 'none'}")
    print("  Top IP addresses: " + ", ".join(
        f"{ip} ({count})" for ip, count in summary["top_ips"]))
    print("  Top paths: " + ", ".join(
        f"{path} ({count})" for path, count in summary["top_paths"]))
    print()
    if not findings:
        print("No anomalies found. Nothing here looks like scanning, "
              "probing, or brute-forcing.")
        return
    counts = Counter(f["severity"] for f in findings)
    breakdown = ", ".join(f"{counts[s]} {s}" for s in
                          ("high", "medium", "low") if counts[s])
    print(f"Findings: {plural(len(findings), 'finding')} ({breakdown})")
    for finding in findings:
        print(f"  [{finding['severity'].upper()}] {finding['kind']}: "
              f"{finding['detail']}")
    print()
    print("A finding is a prompt to look closer, not proof of a break-in. "
          "Check whether the flagged requests succeeded (2xx) and whether "
          "the address is one you recognise (your own testing, a health "
          "check, a search crawler).")


SAMPLE_LOG = """\
198.51.100.23 - - [24/Dec/2026:07:58:01 +0900] "GET / HTTP/1.1" 200 5123 "https://search.example/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
198.51.100.23 - - [24/Dec/2026:07:58:03 +0900] "GET /style.css HTTP/1.1" 200 2048 "https://example.com/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
203.0.113.7 - - [24/Dec/2026:08:01:10 +0900] "GET /.env HTTP/1.1" 404 153 "-" "sqlmap/1.8#stable (https://sqlmap.org)"
203.0.113.7 - - [24/Dec/2026:08:01:11 +0900] "GET /.git/config HTTP/1.1" 404 153 "-" "sqlmap/1.8#stable (https://sqlmap.org)"
203.0.113.7 - - [24/Dec/2026:08:01:12 +0900] "GET /wp-login.php HTTP/1.1" 404 153 "-" "sqlmap/1.8#stable (https://sqlmap.org)"
203.0.113.7 - - [24/Dec/2026:08:01:13 +0900] "GET /admin HTTP/1.1" 404 153 "-" "sqlmap/1.8#stable (https://sqlmap.org)"
203.0.113.7 - - [24/Dec/2026:08:01:14 +0900] "GET /backup.zip HTTP/1.1" 404 153 "-" "sqlmap/1.8#stable (https://sqlmap.org)"
203.0.113.7 - - [24/Dec/2026:08:01:15 +0900] "GET /phpmyadmin/ HTTP/1.1" 404 153 "-" "sqlmap/1.8#stable (https://sqlmap.org)"
203.0.113.7 - - [24/Dec/2026:08:01:16 +0900] "GET /old-page HTTP/1.1" 404 153 "-" "sqlmap/1.8#stable (https://sqlmap.org)"
203.0.113.7 - - [24/Dec/2026:08:01:17 +0900] "GET /test HTTP/1.1" 404 153 "-" "sqlmap/1.8#stable (https://sqlmap.org)"
203.0.113.7 - - [24/Dec/2026:08:01:18 +0900] "GET /config.php HTTP/1.1" 404 153 "-" "sqlmap/1.8#stable (https://sqlmap.org)"
203.0.113.7 - - [24/Dec/2026:08:01:19 +0900] "GET /db.sql HTTP/1.1" 404 153 "-" "sqlmap/1.8#stable (https://sqlmap.org)"
203.0.113.7 - - [24/Dec/2026:08:01:20 +0900] "GET /..%2f..%2fetc/passwd HTTP/1.1" 403 153 "-" "sqlmap/1.8#stable (https://sqlmap.org)"
192.0.2.55 - - [24/Dec/2026:08:03:44 +0900] "TRACE / HTTP/1.1" 405 153 "-" "Mozilla/5.0 (compatible; Nikto/2.5.0)"
198.51.100.23 - - [24/Dec/2026:08:05:30 +0900] "GET /about HTTP/1.1" 200 3110 "https://example.com/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
"""

SAMPLE_CLEAN_LOG = """\
198.51.100.23 - - [24/Dec/2026:07:58:01 +0900] "GET / HTTP/1.1" 200 5123 "https://search.example/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
198.51.100.23 - - [24/Dec/2026:07:58:03 +0900] "GET /style.css HTTP/1.1" 200 2048 "https://example.com/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
192.0.2.10 - - [24/Dec/2026:08:02:11 +0900] "GET /blog/hello HTTP/1.1" 200 6210 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Safari/605.1.15"
192.0.2.10 - - [24/Dec/2026:08:02:19 +0900] "GET /favicon.ico HTTP/1.1" 404 153 "https://example.com/blog/hello" "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Safari/605.1.15"
198.51.100.23 - - [24/Dec/2026:08:05:30 +0900] "GET /about HTTP/1.1" 200 3110 "https://example.com/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Flag scanner user-agents, 404 bursts, and suspicious "
                    "paths in your own Apache/Nginx access log. Local only; "
                    "nothing is sent anywhere.")
    parser.add_argument("logfile", nargs="?",
                        help="path to an access log (common/combined format); "
                             "use - to read from standard input")
    parser.add_argument("--sample", action="store_true",
                        help="analyse a built-in sample log full of probes")
    parser.add_argument("--sample-clean", action="store_true",
                        help="analyse a built-in sample log of normal traffic")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON")
    parser.add_argument("--burst-threshold", type=int, default=10,
                        help="404 (or 401/403) responses from one IP inside "
                             "the window that count as a burst (default 10)")
    parser.add_argument("--window-minutes", type=int, default=10,
                        help="burst window in minutes (default 10)")
    parser.add_argument("--rate-threshold", type=int, default=300,
                        help="requests from one IP inside the window that "
                             "count as a high rate (default 300)")
    parser.add_argument("--top", type=int, default=5,
                        help="how many top IPs/paths to list (default 5)")
    args = parser.parse_args(argv)

    modes = sum([bool(args.logfile), args.sample, args.sample_clean])
    if modes != 1:
        parser.error("give exactly one of: a log file, --sample, "
                     "or --sample-clean")
    if args.burst_threshold < 2 or args.window_minutes < 1 \
            or args.rate_threshold < 2 or args.top < 1:
        parser.error("thresholds and --top must be positive "
                     "(burst/rate thresholds at least 2)")

    if args.sample:
        source, text = "built-in sample (probing traffic)", SAMPLE_LOG
    elif args.sample_clean:
        source, text = "built-in sample (normal traffic)", SAMPLE_CLEAN_LOG
    elif args.logfile == "-":
        source, text = "standard input", sys.stdin.read()
    else:
        path = Path(args.logfile)
        if not path.is_file():
            print(f"error: no such file: {path}", file=sys.stderr)
            return 2
        source = str(path)
        text = path.read_text(encoding="utf-8", errors="replace")

    entries, unparsed = parse_lines(text.splitlines())
    if not entries:
        print("error: no lines matched the Apache/Nginx common or combined "
              "log format. Check the file is an access log (not an error "
              "log) and uses the default log_format.", file=sys.stderr)
        return 2

    findings = analyse(entries, args.burst_threshold,
                       args.window_minutes, args.rate_threshold)
    summary = summarise(entries, unparsed, args.top)

    if args.json:
        print(json.dumps({"source": source, "summary": summary,
                          "findings": findings}, indent=2))
    else:
        print_report(source, summary, findings, args.top)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
