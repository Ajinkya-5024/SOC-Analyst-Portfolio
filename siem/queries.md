# Splunk SIEM lab
Import data/windows.csv into index soc_lab. Configure timestamp extraction from timestamp. Select All time.

Failed logins by source (five-minute fixed buckets):
```spl
index=soc_lab event_id=4625 | bin _time span=5m | stats count by _time src_ip user host | where count>=5
```
Event timeline:
```spl
index=soc_lab | timechart span=1m count by event_id
```
Source summary:
```spl
index=soc_lab | stats count by src_ip event_id
```
Create a dashboard with these three panels. Expected: six failures and two successes; one suspicious source. Fixed buckets can miss events spanning boundaries; Python uses a rolling window. Queries supplied but not executed in Splunk.
