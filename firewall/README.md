# Advanced Firewall Security Monitoring Lab
AI-assisted defensive simulation using synthetic logs and reserved documentation IPs. No live firewall changes or network scanning.

## Run
From this directory: `python analyze.py` and `python -m unittest -v`.

## Detection
Rolling 60-second window per source/destination. Five distinct destination ports flag possible scanning; five denied connections flag repeated denied traffic. Allowed SSH/RDP/SMB traffic triggers contextual review. Scores are illustrative, not probabilities. Alerts deduplicate per source/destination/type for the run. Expected three alerts on sample data. Tests supplied; execution not verified in this upload.

## Firewall policy and response
Default deny inbound; allow only approved services and trusted management sources. Review business justification, asset ownership and false positives before proposing temporary source blocks. Obtain approval, document scope and expiry, monitor impact, and retain rollback instructions. Never automatically block production traffic based solely on this lab.

## Limitations
CSV is simplified; no vendor-specific parser, live firewall integration, dashboard or real packet inspection. Legitimate vulnerability scans and administrative traffic can trigger alerts. Risk scoring is heuristic.
