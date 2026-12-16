import json,sys
from collections import defaultdict,deque
from datetime import datetime,timedelta
class Protection:
    def __init__(self):
        self.failures=defaultdict(deque)
        self.transfers=defaultdict(deque)
        self.revoked=set()
    def process(self,e):
        t=datetime.fromisoformat(e['time'])
        key=(e['user'],e['session'])
        reason=None
        if key in self.revoked:
            return dict(event=e,decision='DENY',alert='Session quarantined')
        if e['type']=='login_failed':
            q=self.failures[key]; q.append(t)
            while q and t-q[0]>timedelta(minutes=5): q.popleft()
            if len(q)>=5: reason='Repeated authentication failures'
        elif e['type'] in ('read','export'):
            if not e.get('authorized',False): reason='Unauthorized protected data access'
            elif e['type']=='export':
                q=self.transfers[key]; q.append((t,int(e['bytes'])))
                while q and t-q[0][0]>timedelta(minutes=5): q.popleft()
                if sum(n for _,n in q)>10_000_000: reason='Unusual export volume'
        if reason:
            self.revoked.add(key)
            return dict(event=e,decision='DENY',alert=reason,action='Simulated session quarantine; require analyst review')
        return dict(event=e,decision='ALLOW' if e['type'] in ('read','export') else 'OBSERVE')
if __name__=='__main__':
    p=Protection()
    for line in sys.stdin:
        if line.strip(): print(json.dumps(p.process(json.loads(line))),flush=True)
