# FW-LAB-001 — simulated investigation
Expected findings: 192.0.2.10 attempts six destination ports on 198.51.100.20 within six seconds; all denied. Possible reconnaissance, not proof of compromise. Separate allowed RDP from 192.0.2.40 requires business-context review. Normal HTTPS from 192.0.2.30 should not alert.

Triage: preserve logs, confirm asset ownership, correlate endpoint and authentication logs, check authorized scanner list, escalate if unexplained. Proposed containment: approved temporary source deny rule with expiry and rollback. No live actions taken.
