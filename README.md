# CyberWatch

CyberWatch is a Python-based security log analysis and intrusion detection tool designed to identify suspicious authentication activity and potential cybersecurity threats.

The project demonstrates practical cybersecurity concepts, algorithm design, data structures, defensive programming, and automated software testing.

## Features

- Rapid brute-force attack detection
- Slow brute-force attack detection
- Distributed brute-force attack detection
- Potential account compromise detection
- Suspicious successful login detection
- Four-level threat severity classification
- Linux SSH and custom authentication log support
- IPv4 and IPv6 address validation
- Malformed log handling
- Configurable detection thresholds
- JSON and text report generation
- Automated unit and integration testing

## Technologies

- Python 3
- JSON
- ipaddress
- unittest
- tempfile
- Git and GitHub

No third-party Python dependencies are required.

## Detection Algorithms

| Detection | Method |
|---|---|
| Rapid brute force | Repeated failed logins within 60 seconds |
| Slow brute force | Repeated failed logins within 600 seconds |
| Distributed brute force | Failed logins across at least three distinct IP addresses within 60 seconds |
| Potential compromise | Successful login shortly after a detected rapid brute-force attempt from the same IP |
| Suspicious successful logins | Repeated successful logins within 60 seconds |

## Threat Severity

| Level | Description |
|---|---|
| LOW | Failed authentication activity below detection thresholds |
| MEDIUM | Potential brute-force or suspicious successful login activity |
| HIGH | Rapid failed authentication activity reaching twice the configured threshold |
| CRITICAL | Potential account compromise |

## Installation

Clone the repository:

```bash
git clone https://github.com/deer5360/CyberWatch.git
cd CyberWatch
```

Run the application:

```bash
python main.py
```

Enter a positive integer to configure the detection threshold.

## Supported Log Formats

### Custom authentication logs

```text
17:00:01 LOGIN_SUCCESS 192.168.1.5
17:00:05 LOGIN_FAILED 192.168.1.8
```

### Linux SSH logs

```text
Dec 29 17:00:01 server sshd[1234]: Failed password for root from 192.168.1.8 port 54321 ssh2
```

Both supported formats can be processed within the same input file.

## Example Output

```text
===== CyberWatch Security Report =====
Total login attempts: 12
Successful logins: 5
Failed logins: 7
Unique IP addresses: 3
Security alerts: 3
Potential account compromises: 1
Failed login percentage: 58.33%
Malformed log entries: 0
Suspicious successful login alerts: 1

===== Threat Severity Summary =====
LOW: 2
MEDIUM: 0
HIGH: 0
CRITICAL: 1

Distributed attack detected: Yes
```

## Project Structure

```text
CyberWatch/
├── main.py
├── test_cyberwatch.py
├── security.log
└── README.md
```

The application generates two additional files:

- `report.txt` — Human-readable security report
- `report.json` — Structured security report for further analysis

## Automated Testing

Run the test suite:

```bash
python -m unittest test_cyberwatch -v
```

**Latest test results: 10/10 passing.**

Tests cover authentication parsing, attack detection, timestamp conversion, IP validation, threat analysis, and mixed-format log processing.

## Data Structures and Algorithms

- Dictionaries for IP-based authentication tracking and threat classification
- Lists for timestamp storage and event processing
- Sets for identifying distinct IP addresses during distributed attack detection
- Tuples for structured authentication events
- Time-window algorithms for detecting suspicious authentication patterns
- Modular functions for parsing, analysis, validation, and reporting

## Current Limitations

- Designed for offline log analysis rather than real-time monitoring.
- Supports selected SSH authentication log formats.
- Assumes chronologically ordered authentication events within a single day.
- Uses configurable rule-based detection rather than machine learning.
- Security alerts indicate potential threats, not confirmed attacks.
- Authentication activity is correlated by IP address rather than individual user accounts.

## Future Improvements

- Real-time log monitoring
- Multi-day timestamp support
- Additional authentication log formats
- Interactive security dashboard
- Improved detection algorithm performance
- User-specific authentication analysis

## Author

**Adeer Saab**

Computer Science student interested in cybersecurity, software engineering, and artificial intelligence.

GitHub: https://github.com/deer5360

## Disclaimer

CyberWatch is an educational defensive cybersecurity project intended for authorized security log analysis. It is not a replacement for enterprise intrusion detection or security monitoring systems.
