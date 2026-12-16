# Incident report — LAB-001
Status: simulated, escalation recommended. Severity: high triage priority, not confirmed compromise.
Evidence: 09:00:00–09:00:25 UTC six failed logons; 09:00:35 successful logon for same account/source/host. Source 192.0.2.10; account labuser; host LAB-PC.
Hypothesis: password guessing followed by possible successful access. Alternative: legitimate user mistyping password.
Actions proposed: validate with account owner, review logon type and MFA, check subsequent activity, escalate to L2, preserve logs. If confirmed and authorized, contain account and revoke sessions. No real containment performed.
Closure criteria: analyst validates cause, documents scope and remediation, obtains approval and records lessons learned.
