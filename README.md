# SOC Analyst Portfolio

AI-assisted defensive cybersecurity learning portfolio. All data is synthetic; no production experience or vendor deployment is claimed.

| Lab | Scope |
|---|---|
| [Authentication detection](analyze.py) | Python rolling-window detection |
| [Splunk](siem/queries.md) | SPL detection design |
| [Phishing](phishing/analysis.md) | Email triage |
| [Windows](windows/analysis.md) | Security events |
| [Network](network/analysis.md) | Wireshark analysis guide; PCAP pending |
| [Incident response](incident/report.md) | Investigation and escalation |
| [Firewall](firewall/README.md) | Traffic detection and risk scoring |
| [Data protection](data-protection/README.md) | Simulated access restriction |
| [Endpoint, AD and SOAR](advanced/README.md) | Offline detection and approval workflow |
| [Sentinel](sentinel/README.md) | KQL design |

## Run locally
Python 3.10+; standard library only. Run `python analyze.py` from root. For each of firewall, data-protection and advanced, follow its README and run unit tests. Vendor tools require separate authorized setup. Python execution verified: seven unit tests passed and authentication script ran successfully. [Verified test report](evidence/test-report.md). Vendor execution and screenshots remain pending.

## Workflow
Collect → detect → triage → document → escalate → approved response.

## Learning and career
[Learning plan](learning.md) · [Resume project descriptions](career/resume-projects.md)

[![SOC lab verification](https://github.com/Ajinkya-5024/SOC-Analyst-Portfolio/actions/workflows/tests.yml/badge.svg)](https://github.com/Ajinkya-5024/SOC-Analyst-Portfolio/actions/workflows/tests.yml)
