# HuntOps: Structured Threat Hunting & Pattern Analysis Framework

> Hypothesis-driven threat hunting mapped to MITRE ATT&CK. Analyzes event patterns across log sources, surfaces IOC clusters, and generates new detection use cases.

---

## Overview

HuntOps is a Python-based threat hunting framework that uses a Claude-powered LLM agent to:

1. **Test 15 MITRE ATT&CK-mapped hypotheses** against your log event data
2. **Identify IOC clusters and pattern anomalies** missed by signature-based detection
3. **Confirm or refute each hypothesis** with confidence scoring
4. **Generate new SIEM detection use cases** from confirmed findings
5. **Produce a structured hunting mission report** ready for stakeholder review

---

## Architecture

```
Log Events (JSON)
      │
      ▼
┌──────────────────────────┐
│  HuntOpsAgent            │  ← Claude LLM agent
│  - run_hunt()            │    tests each ATT&CK
│  - run_all_hunts()       │    hypothesis against
│  - generate_use_cases()  │    event data
└──────────────────────────┘
      │
      ▼
┌──────────────────────────┐
│  Report Generator        │  ← Confirmed findings
│  - Mission report (.txt) │    + IOC clusters
│  - Raw findings (.json)  │    + new detection rules
└──────────────────────────┘
```

---

## MITRE ATT&CK Coverage — 15 Hunting Hypotheses

| Hunt ID | Technique | Focus |
|---|---|---|
| H001 | T1071 — Application Layer Protocol | DNS tunneling, C2 beaconing |
| H002 | T1078 — Valid Accounts | Credential abuse, impossible travel |
| H003 | T1059 — Command & Scripting Interpreter | Encoded PowerShell, LOLBins |
| H004 | T1110 — Brute Force | Password spray, credential stuffing |
| H005 | T1021 — Remote Services | Lateral movement via RDP/SSH |
| H006 | T1548 — Privilege Escalation | Sudo abuse, token manipulation |
| H007 | T1048 — Exfiltration Over Alt Protocol | DNS/ICMP exfil |
| H008 | T1053 — Scheduled Task / Job | Malicious cron/task persistence |
| H009 | T1190 — Exploit Public-Facing App | Web app exploitation |
| H010 | T1036 — Masquerading | Process name spoofing |
| H011 | T1566 — Phishing | Malicious attachment delivery |
| H012 | T1552 — Unsecured Credentials | Plaintext credential exposure |
| H013 | T1530 — Data from Cloud Storage | S3/GCS/Azure Blob abuse |
| H014 | T1055 — Process Injection | DLL injection, memory writes |
| H015 | T1602 — Data from Config Repository | SNMP/TFTP enumeration |

---

## Requirements

- Python 3.9+
- Anthropic API key

```bash
pip install -r requirements.txt
```

---

## Setup

```bash
git clone https://github.com/<your-username>/huntops.git
cd huntops
pip install -r requirements.txt
export ANTHROPIC_API_KEY="your-api-key-here"
```

---

## Usage

### Run all 15 hypotheses against built-in sample events
```bash
python huntops.py
```

### Run against your own log events
```bash
python huntops.py --events my_logs.json --output mission_report.txt
```

### Run specific hypotheses only
```bash
python huntops.py --techniques H001 H003 H007 --mission "DNS Hunt"
```

### Save raw JSON findings too
```bash
python huntops.py --events logs.json --output report.txt --json-out findings.json
```

### Name your mission
```bash
python huntops.py --mission "Weekly Threat Hunt — Jan 2026" --output weekly_report.txt
```

---

## Input Format

### Log Events (`--events`)
```json
[
  {
    "event_id": "E001",
    "timestamp": "2026-01-15T02:14:33Z",
    "source_ip": "10.0.0.45",
    "dest_ip": "203.0.113.99",
    "user": "svc_backup",
    "process": "powershell.exe",
    "command_line": "powershell -enc JABjAGwAaQBlAG4AdA...",
    "event_type": "process_creation",
    "source": "EDR"
  }
]
```

### Custom Hypotheses (`--hypotheses`)
```json
[
  {
    "id": "H016",
    "technique_id": "T1040",
    "technique_name": "Network Sniffing",
    "hypothesis": "An adversary may be capturing network traffic to steal credentials.",
    "hunt_focus": "tcpdump/Wireshark processes on non-admin hosts",
    "data_sources": ["EDR", "Process logs"]
  }
]
```

---

## Sample Output

```
======================================================================
  HuntOps — Threat Hunting Mission Report
  Mission    : Hunt Mission Alpha
  Generated  : 2026-01-15 10:35:00 UTC
  Hypotheses tested   : 15
  Hypotheses confirmed: 4
======================================================================

RISK SUMMARY
----------------------------------------
  CRITICAL    : 2
  HIGH        : 1
  MEDIUM      : 1

CONFIRMED FINDINGS
----------------------------------------

  [CRITICAL] H001 | T1071 — Application Layer Protocol Abuse
  Confidence   : high
  Matched Events: E002
  IOC Clusters  : 847 DNS queries to single external domain; 2.4MB outbound
  Finding       : Host 10.0.0.45 (svc_backup) generated 847 DNS queries to
                  a1b2c3d4.malicious-tunnel.com with 2.4MB outbound — classic
                  DNS tunneling pattern consistent with C2 or data exfiltration.
  Detection Rule: Alert when single host generates >200 DNS queries/hour to
                  same external domain with high outbound byte count.
  Sigma         : dns_query_count > 200 and bytes_out > 500000 and unique_domains = 1
  Actions       : Isolate host | Block domain at DNS resolver | Escalate to IR

NEW DETECTION USE CASES
----------------------------------------

Use Case 1: DNS Tunneling Detection
  Description : Detect hosts generating abnormal DNS query volumes to single domains
  Data Source : DNS logs, Network flow
  Condition   : query_count > 200/hr per host per domain AND bytes_out > 500KB
  Severity    : Critical
  MITRE       : T1071 — Application Layer Protocol Abuse
  False Pos.  : Whitelist known CDN and update domains
  Response    : Block domain, isolate host, open P1 incident
...
```

---

## Project Structure

```
huntops/
├── huntops.py            # Main agent and CLI
├── sample_events.json    # Example log events for testing
├── requirements.txt      # Dependencies
├── README.md             # This file
└── .gitignore            # Protects API keys and reports
```

---

## Author

**Krutika Jagdale**
M.S. Cybersecurity — University of Colorado Denver
[LinkedIn](https://www.linkedin.com/) | krutikarajeshjagdale@gmail.com

---

## License

MIT License — free to use, modify, and distribute.
