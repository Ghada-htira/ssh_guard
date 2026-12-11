# ssh_guard

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)

**ssh_guard** is a defensive Python tool for analyzing `sshd` authentication logs. It detects brute-force attempts, flags potentially compromised accounts, and generates actionable reports for security teams.

It can analyze either a complete log file or monitor a growing file continuously (similar to `tail -f`). It makes **no network connections**: all analysis is performed locally.

The project was developed and validated using the public [Loghub SSH dataset](https://github.com/logpai/loghub), which contains real, anonymized logs from an Internet-exposed SSH server.

## Table of Contents

- [Features](#features)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Detection Rules](#detection-rules)
- [Command-Line Reference](#command-line-reference)
- [Continuous Monitoring](#continuous-monitoring)
- [Analysis Report](#analysis-report)
- [Comparison with a Statistical Detector](#comparison-with-a-statistical-detector)
- [IP Geolocation](#ip-geolocation)
- [Architecture](#architecture)
- [Design Decisions](#design-decisions)
- [Tool Security](#tool-security)
- [Tests and Security Audit](#tests-and-security-audit)
- [Limitations and Future Improvements](#limitations-and-future-improvements)
- [Data, Privacy, and Licenses](#data-privacy-and-licenses)

## Features

- **Robust log parsing:** Reads files line by line using a generator (the entire file is never loaded into memory), extracts events with regular expressions, and tracks the number of lines read, recognized, and ignored. Malformed or irrelevant lines never interrupt the analysis.
- **Three extensible detection rules:** Brute force, user enumeration, and possible account compromise. Thresholds can be configured through command-line options.
- **Efficient sliding window:** Uses one `deque` per IP address, with linear time complexity relative to the number of events.
- **Batch and streaming modes:** The same detection logic is used to analyze a complete file or monitor a growing file, with real-time alerts.
- **Automatic Markdown reports:** Includes numerical summaries, the SHA-256 fingerprint of the analyzed file, severity-ranked alerts, charts, and remediation recommendations.
- **Exports:** Alerts can be exported as JSON or appended continuously to a JSON Lines file.
- **Optional statistical detector:** Uses IsolationForest and compares its results with fixed detection rules.
- **Offline IP geolocation:** Uses a MaxMind GeoLite2 database.
- **Automated testing and static security analysis:** Around one hundred pytest tests and a Bandit security audit.

## Installation

Python 3.10 or later is required.

```bash
git clone https://github.com/Ghada-htira/ssh_guard.git
cd ssh_guard
python -m venv .venv
```

Activate the virtual environment:

```powershell
# Windows (PowerShell)
.venv\Scripts\Activate.ps1
```

```bash
# macOS / Linux
source .venv/bin/activate
```

Then install the dependencies:

```bash
pip install -r requirements.txt
```

**Dataset.** No log files are included in this repository. For example, download `OpenSSH_2k.log` (approximately 2,000 lines) from the `SSH` directory of the [Loghub repository](https://github.com/logpai/loghub) and place it in `data/`. Any `sshd` syslog-formatted file can be used.

## Quick Start

```bash
python main.py data/OpenSSH_2k.log
```

Example output (excerpt from the `OpenSSH_2k.log` dataset):

```text
Lines read: 2001 | recognized: 633 | ignored: 1368
14 alert(s)

[HIGH    ] BRUTE_FORCE         112.95.230.3    10/12 07:27:52 -> 07:28:51  n=26  26 authentication failures (threshold: 5 in 10 min)
[HIGH    ] USER_ENUMERATION    103.99.0.122    10/12 09:11:20 -> 11:04:45  n=81  19 distinct usernames attempted (threshold: 5)
[HIGH    ] BRUTE_FORCE         183.62.140.253  10/12 10:54:29 -> 11:04:43  n=286  286 authentication failures (threshold: 5 in 10 min)
```

Each line displays the severity, detection rule, IP address, relevant time period, number of events, and a description. Alerts are sorted by descending severity and then by date.

Other examples:

```bash
# More sensitive thresholds: 3 failures in 5 minutes, 4 distinct usernames
python main.py data/OpenSSH_2k.log --threshold 3 --window 5 --users 4

# Export alerts as JSON
python main.py data/OpenSSH_2k.log --json reports/alerts.json

# Generate the full report (Markdown + charts) in reports/
python report.py data/OpenSSH_2k.log
```

## Detection Rules

All three rules share the following parameters: **N** (`--threshold`), **T** (`--window`, in minutes), and **K** (`--users`).

| Rule | Trigger condition | Severity |
|---|---|---|
| `BRUTE_FORCE` | The same IP address accumulates at least **N** authentication failures within a sliding window of **T** minutes. | `MEDIUM`, then `HIGH` at 3 × N failures |
| `USER_ENUMERATION` | The same IP address attempts at least **K** distinct usernames. | `MEDIUM`, then `HIGH` at 3 × K usernames |
| `POSSIBLE_COMPROMISE` | A successful login comes from an IP address that had just accumulated at least **N** failures during the previous **T** minutes. | `CRITICAL` |

Behavioral details:

- **Inclusive time window:** Two failures exactly T minutes apart are considered part of the same window.
- **One alert per episode:** While an IP remains above the threshold, the existing alert is updated (end time and event count) instead of generating repeated alerts. A new alert is generated only after a pause causes the IP to fall below the threshold.
- **Enumeration has no time window:** Distinct usernames are counted over the entire analyzed period. `Invalid user` entries are included, and a username is never counted twice.
- **Possible compromise:** After the alert is generated, the IP's previous failures are cleared to prevent the same events from triggering another alert.

### Recognized Events

| Type | Log pattern | Counted as a failure |
|---|---|---|
| `FAILED_PASSWORD` | `Failed password for <user> from <ip>` | Yes |
| `FAILED_PASSWORD_INVALID_USER` | `Failed password for invalid user <user> from <ip>` | Yes |
| `ACCEPTED` | `Accepted <method> for <user> from <ip>` | No |
| `INVALID_USER` | `Invalid user <user> from <ip>` | No |
| `MAX_AUTH_EXCEEDED` | `maximum authentication attempts exceeded for ...` | No |

`INVALID_USER` is intentionally not counted as a failure: this line often accompanies `Failed password for invalid user` and counting both would duplicate the event.

### Ignored Lines

In the `OpenSSH_2k.log` dataset, 1,368 of the 2,001 lines are ignored. Most are duplicate messages or events that do not provide useful information for detection:

| Pattern | Reason for exclusion |
|---|---|
| `pam_unix(sshd:auth): authentication failure`, `check pass; user unknown` | PAM echoes associated with each failure; counting them would duplicate failures. |
| `input_userauth_request: invalid user ...` | Duplicate of lines already analyzed. |
| `Received disconnect`, `Connection closed`, `Did not receive identification string` | Connection events, not authentication outcomes. |
| `PAM N more authentication failures`, `ignoring max retries` | Summary lines that duplicate failures already counted. |
| `reverse mapping checking getaddrinfo ... POSSIBLE BREAK-IN ATTEMPT` | DNS warning without a username. |

Lines matching `message repeated N times` are also ignored, which slightly underestimates the number of failures.

## Command-Line Reference

### `main.py`: Detection

```text
python main.py LOGFILE [options]
```

| Option | Description | Default |
|---|---|---|
| `--threshold N` | Number of failures required to trigger a brute-force or possible-compromise alert. | 5 |
| `--window T` | Sliding-window duration, in minutes. | 10 |
| `--users K` | Number of distinct usernames required to trigger a user-enumeration alert. | 5 |
| `--year` | Year of the logs (not included in the syslog format). | 2025 |
| `--json FILE` | Export alerts as JSON (batch mode). | Disabled |
| `--geo BASE.mmdb` | Add each IP address's country to alerts (see [IP Geolocation](#ip-geolocation)). | Disabled |
| `--follow` | Continuously monitor the file and display real-time alerts. | Disabled |
| `--from-start` | With `--follow`: process the existing file contents before monitoring new lines. | Disabled |
| `--poll-interval S` | With `--follow`: polling interval, in seconds. | 1.0 |
| `--alerts-log FILE` | With `--follow`: append each alert to a JSON Lines file. | Disabled |

All inputs are validated: numeric values must be strictly positive integers, the log file must exist, and output files must point to an existing directory. Incompatible option combinations are rejected with a clear error message (for example, `--json` with `--follow`, `--from-start` or `--alerts-log` without `--follow`, or `--alerts-log` pointing to the same file being analyzed).

### Other Scripts

| Script | Purpose |
|---|---|
| `report.py LOGFILE` | Generates the Markdown report and charts in `reports/`. |
| `compare.py LOGFILE` | Compares fixed detection rules with an IsolationForest detector. |
| `geo_report.py LOGFILE --geo BASE.mmdb` | Shows the geographic distribution of authentication failures. |
| `simulate_attack.py FILE` | Adds simulated attack events to a test file so that `--follow` can be tested. |

## Continuous Monitoring

With `--follow`, the file is monitored continuously and each alert is displayed as soon as it is generated. Press Ctrl+C to stop; a summary is displayed afterward.

```bash
# Process only new lines and append alerts to a JSON Lines file
python main.py /var/log/auth.log --follow --alerts-log reports/alerts.jsonl

# Process the existing log first, then continue monitoring it
python main.py data/OpenSSH_2k.log --follow --from-start
```

How it works:

- By default, monitoring starts **at the end of the file**: only new lines are analyzed. `--from-start` first processes the existing contents.
- The file is checked at regular intervals (`--poll-interval`). This approach has no external dependencies and behaves consistently on Windows, Linux, and macOS.
- A partially written line is analyzed only after its newline character is written.
- **Truncation** (`copytruncate`) and **log rotation** (replacement with a new file) are detected.
- Detectors switch to real-time mode: an alert is emitted **as soon as the threshold is crossed**, without waiting for the episode to end (which may never happen in a live stream). A second alert is emitted if the episode reaches `HIGH` severity, so there are at most two alerts per episode.

### Try It Without Using Real Logs

In a first terminal:

```bash
python main.py data/live_test.log --follow --threshold 3
```

In a second terminal:

```bash
python simulate_attack.py data/live_test.log --count 6 --delay 1
```

`simulate_attack.py` appends fake failures using the current time. Its default simulated IP address (`203.0.113.50`) belongs to a range reserved for documentation and does not belong to a real user.

## Analysis Report

```bash
python report.py data/OpenSSH_2k.log
```

The report is saved to `reports/report.md`, along with PNG charts. It contains:

- A **numerical summary:** lines read, recognized, and ignored; distinct IP addresses; the proportion of failures involving invalid usernames; and the most targeted account.
- The **SHA-256 fingerprint** of the analyzed file and the **analysis date**, to help establish evidence integrity. The hash is calculated in 1 MiB blocks, keeping memory usage constant even for very large files.
- **Alerts grouped by severity.**
- The **top 10 most active IP addresses**, hourly distribution of attempts, and most frequently targeted usernames (using pandas).
- Three readable charts with titles, labeled axes, and units.
- **Three evidence-based remediation recommendations.** Supporting figures (for example, the proportion of failures targeting `root`) are calculated from the data rather than hard-coded.

Usernames come from the logs and may therefore be controlled by a potential attacker. They are sanitized before being written to the Markdown report.

## Comparison with a Statistical Detector

Fixed detection rules rely on manually selected thresholds. `compare.py` compares them with an **unsupervised** detector (IsolationForest from scikit-learn), which learns what typical behavior looks like in the dataset and flags unusual IP addresses.

```bash
python compare.py data/OpenSSH_2k.log
python compare.py data/OpenSSH_2k.log --contamination 0.1
```

Each IP address is represented by seven features: number of failures, number of distinct usernames, number of events, activity duration, peak failures per minute, proportion of failures involving invalid usernames, and whether a successful login occurred.

| Option | Description | Default |
|---|---|---|
| `--contamination` | Expected proportion of IP addresses considered anomalous, in ]0, 0.5]. | 0.05 |
| `--threshold`, `--window`, `--users` | Thresholds used by the fixed rules for comparison. | 5, 10, 5 |
| `--year` | Year of the logs. | 2025 |
| `--output-dir` | Output directory. | `reports` |

The detector is reproducible (fixed random seed), returns no results when fewer than 20 IP addresses are available (too little data), and never flags an IP address with no authentication failures.

The comparison generates `reports/comparison.md` (overlap, effect of `contamination`, and IP addresses flagged by only one approach) and `reports/comparison.png`:

![Fixed rules vs. IsolationForest](reports/comparison.png)

**There is no ground truth:** the fixed rules are used as a reference, not as ground truth. On `OpenSSH_2k.log` (26 profiled IP addresses), the rules flag 9 IP addresses and the model flags 2, both of which were already flagged by the rules (precision 1.00, recall 0.22). The model does not identify anything new: it assumes anomalies are rare, whereas more than one-third of the IP addresses in this dataset are flagged by the rules. The fixed rules therefore remain the primary detection mechanism; the model is mainly useful for ranking the most extreme cases. A detailed analysis is available in [`docs/analyse_critique.md`](docs/analyse_critique.md).

## IP Geolocation

Countries are identified **offline** using a MaxMind GeoLite2 database. No network requests are made; the database is read from disk.

**Setup.** The database is not included in this repository. Create a free account at [maxmind.com](https://www.maxmind.com), accept the GeoLite license agreement, download **GeoLite2 Country** in **MMDB** format, and place the file in `data/geo/` (`.mmdb` files are ignored by Git). The **City** database also works.

```bash
pip install geoip2
python main.py data/OpenSSH_2k.log --geo data/geo/GeoLite2-Country.mmdb
python geo_report.py data/OpenSSH_2k.log --geo data/geo/GeoLite2-Country.mmdb
```

With `--geo`, each alert receives a suffix: the country code (`[CN]`), `[private]` for a non-routable address (which is never looked up in the database), or `[?]` for a public IP address that is not found in the database. This option also works with `--follow`.

```text
[HIGH    ] BRUTE_FORCE         183.62.140.253  10/12 10:54:29 -> 11:04:43  n=286  286 authentication failures (threshold: 5 in 10 min)  [CN]
```

`geo_report.py` writes `reports/geo_report.md` (authentication failures and distinct IP addresses by country, plus the top IP addresses) and `reports/geo_countries.png`. In the `OpenSSH_2k.log` example, 519 authentication failures originate from 10 countries; China accounts for 66%.

![Geographic origin of authentication failures](reports/geo_countries.png)

Keep in mind that IP geolocation is approximate. It indicates where an IP address is registered, not the attacker's physical location. VPNs, proxies, and compromised machines can distort the country information, and a country with a high number of events should not automatically be blocked in its entirety. A country can also hide a single highly active IP address: in the example above, Mexico accounts for 15% of failures but corresponds to only one IP address.

## Architecture

```text
                       ┌──────────────┐
 log file ───────────▶ │  LogParser   │  generator: reads line by line,
 (batch or follow)     │  (regex)     │  tracks read / recognized / ignored lines
                       └──────┬───────┘
                              │  immutable LogEntry + EventType
                              ▼
                       ┌──────────────┐
                       │ Detection    │  runs detectors, aggregates alerts,
                       │ Engine       │  sorts by severity and then by date
                       └──────┬───────┘
        ┌─────────────────────┼─────────────────────┐
        ▼                     ▼                     ▼
 BruteForceDetector  UserEnumerationDetector  CompromiseDetector  (Detector, ABC)
        └─────────────────────┬─────────────────────┘
                              ▼
                           Alert ──▶ display · JSON · JSON Lines · report · country
```

```text
ssh_guard/
├── ssh_guard/
│   ├── models.py        EventType, LogEntry
│   ├── parser.py        LogParser: generator, regex, counters
│   ├── alerts.py        Severity, Alert
│   ├── detectors.py     Detector (ABC), StreamingDetector,
│   │                    BruteForce / UserEnumeration / Compromise
│   ├── engine.py        DetectionEngine (batch and streaming modes)
│   ├── follow.py        monitoring a growing file
│   ├── live.py          real-time alert processing and display
│   ├── export.py        JSON alert export
│   ├── analysis.py      pandas statistics
│   ├── plots.py         matplotlib charts
│   ├── integrity.py     block-based SHA-256 fingerprint
│   ├── ml_detector.py   per-IP profiles and IsolationForest detector
│   ├── comparison.py    comparison of fixed rules and statistical model
│   └── geo.py           offline GeoLite2 geolocation
├── tests/               pytest tests
├── docs/
│   └── analyse_critique.md
├── reports/             generated reports and charts
├── data/                log files to analyze (not version-controlled)
├── main.py              detection (batch and continuous monitoring)
├── report.py            analysis report
├── compare.py           fixed rules vs. IsolationForest
├── geo_report.py        geographic report
├── simulate_attack.py   fake events for testing continuous monitoring
├── bandit_report.txt    security audit results
├── bandit_report.json
├── pytest.ini
└── requirements.txt
```

## Design Decisions

- **Missing year:** The syslog format does not include a year, so 2025 is used by default (`--year` can override it). Detection relies on time differences. A limitation is that logs spanning two calendar years (December followed by January) may be ordered incorrectly.
- **Memory usage:** Log parsing is lazy. In batch mode, `DetectionEngine` materializes and sorts only recognized events (far fewer than the raw log lines), because multiple detectors need to process them. In streaming mode, events are not materialized.
- **Complexity:** Each event enters and leaves a `deque` at most once. Sliding-window processing is therefore O(n), not quadratic.
- **One implementation for two modes:** `detect()` is built on top of `feed()`, so batch and streaming modes share exactly the same detection logic. Tests compare both modes using randomized data.
- **Extensibility:** A new detector can inherit from `Detector` (or `StreamingDetector` for continuous monitoring) and be added to the list passed to `DetectionEngine`.
- **Severity levels:** Increasing severity from `MEDIUM` to `HIGH` at 3 × the threshold is an arbitrary choice, documented and easy to change.
- **Chronological alerts:** Continuous monitoring assumes log entries arrive in chronological order, as they normally do when following a live log file.

## Tool Security

The tool analyzes data that may have been generated by attackers, so it does not trust log contents.

- No `eval`, `exec`, or `subprocess`; no hard-coded secrets or paths.
- Command-line arguments are validated (types, ranges, file existence, and option combinations).
- IP addresses are validated with Python's `ipaddress` module. A line with an invalid IP address or date is counted as ignored.
- Usernames are sanitized before being written to the Markdown report (an attacker can freely choose the username they attempt, including values containing HTML or pipe characters).
- A tolerant text encoding is used so invalid bytes do not interrupt analysis.
- The SHA-256 fingerprint of the analyzed file is included in the report.

## Tests and Security Audit

```bash
pytest
```

Around one hundred tests cover parsing (one test per event type, malformed lines, and counters), every detector (positive, negative, and threshold-boundary cases), the engine, batch and streaming modes, file monitoring (without real waiting: waiting is simulated and triggers the writes itself), exports, pandas analysis, the statistical detector, and geolocation (using a mock reader, so the MaxMind database is not required for tests).

On Windows, two file-monitoring tests are skipped because they rename or delete an open file, which Windows does not allow.

Static security analysis with [Bandit](https://bandit.readthedocs.io):

```bash
bandit -r ssh_guard main.py report.py compare.py simulate_attack.py geo_report.py \
       -f txt -o bandit_report.txt
```

The results are saved in `bandit_report.txt` and `bandit_report.json`. Tests are excluded from the audit because their `assert` statements trigger Bandit warning B101, a pytest-related false positive. Two B105 warnings ("hardcoded password") referred to `EventType` labels for user enumeration, which contain the word "password" but are not secrets. These are documented with a `# nosec B105` comment in `ssh_guard/models.py`.

## Limitations and Future Improvements

Known limitations:

- **Slow attacks:** An IP address that spaces attempts more than T minutes apart can evade both the fixed rules and the statistical model.
- **NAT gateways:** Multiple legitimate users behind the same IP address may trigger false positives.
- **Distributed attacks:** The rules operate per IP address. A botnet distributing attempts across many addresses may never reach the threshold on any single IP.
- **`message repeated N times` lines:** These are ignored, resulting in a slight undercount of failures.
- **Continuous monitoring:** Per-IP state never expires. In long-running deployments, inactive IP states should be purged. Log entries must arrive in chronological order.
- **Statistical detector:** It requires the expected proportion of flagged IPs to be set through `contamination`, does not explain its decisions, and may be unstable with few IP addresses.
- **Geolocation:** It is approximate, affected by VPNs and proxies, and the current database may not reflect the actual location at the time older logs were recorded.

Potential improvements include adaptive or subnet-based thresholds, email or webhook alerts, automatic blocking through a firewall based on `HIGH` alerts, cleanup of inactive states, detection of distributed attacks by grouping subnets, and support for additional log formats.

The full critical analysis (threshold choices, false positives and negatives, and limitations) is available in [`docs/analyse_critique.md`](docs/analyse_critique.md).

## Data, Privacy, and Licenses

- **Defensive use:** The tool analyzes existing data. It makes no network requests and contains no offensive code.
- **Logs:** IP addresses and usernames in real logs may be personal data. Do not publish your own logs. `.log` files in the `data/` directory are excluded from the repository.
- **Loghub:** Demonstration logs come from the public [Loghub repository](https://github.com/logpai/loghub). Refer to that repository for its terms of use.
- **GeoLite2:** The MaxMind database is not redistributed with this repository. It is subject to MaxMind's GeoLite license agreement, which you accept when creating your account. This product includes GeoLite2 data created by MaxMind, available at <https://www.maxmind.com>.
- **Code license:** The repository author should specify a license (for example, MIT) by adding a `LICENSE` file.
