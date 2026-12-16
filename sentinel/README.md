# Microsoft Sentinel detection design
KQL examples for Windows SecurityEvent table, requiring an authorized Sentinel workspace with Windows security events ingested. Not deployed or executed; avoid Azure charges.

```kusto
SecurityEvent
| where TimeGenerated > ago(1h) and EventID == 4625
| summarize Failures=count() by Account, IpAddress, Computer, bin(TimeGenerated, 5m)
| where Failures >= 5
```

```kusto
SecurityEvent
| where TimeGenerated > ago(1h) and EventID in (4728,4732,4756)
| project TimeGenerated, Computer, Account, EventID, Activity
```

Configure scheduled analytics, map account and IP entities, validate against known benign activity, investigate incidents and escalate. Fixed buckets can miss boundary-spanning activity. Verify schema and permissions before deployment.
