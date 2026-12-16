"""Offline defensive SOC simulation; no live endpoint actions."""
from collections import defaultdict
def detect(events):
    alerts=[]; changes=defaultdict(set); failures=defaultdict(int)
    for e in events:
        host=e['host']; kind=e['kind']; reason=None
        if kind=='file_change' and e.get('extension')=='.locked':
            changes[host].add(e['file'])
            if len(changes[host])==5: reason='Possible ransomware activity'
        elif kind=='process' and e.get('office_parent') and e.get('shell_child'):
            reason='Suspicious Office child process'
        elif kind=='ad_failure':
            failures[(host,e['user'])]+=1
            if failures[(host,e['user'])]==5: reason='Repeated domain authentication failures'
        elif kind=='ad_privileged_group_change':
            reason='Privileged group membership changed'
        if reason:
            alerts.append({'host':host,'reason':reason,'action':'Escalate for analyst approval','status':'pending'})
    return alerts
def respond(alert,approved=False):
    return {'host':alert['host'],'action':'SIMULATED_ISOLATION' if approved else 'REVIEW_REQUIRED'}
if __name__=='__main__':
    import json
    from pathlib import Path
    events=json.loads(Path(__file__).with_name('events.json').read_text())
    print(json.dumps(detect(events),indent=2))
