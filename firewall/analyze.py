import csv,json,ipaddress
from pathlib import Path
from collections import defaultdict
from datetime import datetime,timedelta
ROOT=Path(__file__).resolve().parent
def analyze(rows):
    windows=defaultdict(list); alerts=[]; emitted=set()
    for r in sorted(rows,key=lambda r:r['timestamp']):
        t=datetime.fromisoformat(r['timestamp'])
        src=str(ipaddress.ip_address(r['src_ip']))
        dst=str(ipaddress.ip_address(r['dst_ip']))
        port=int(r['dst_port'])
        if not 1<=port<=65535: raise ValueError('Invalid port')
        key=(src,dst)
        windows[key]=[(a,b,c) for a,b,c in windows[key] if t-a<=timedelta(seconds=60)]
        windows[key].append((t,port,r['action']))
        ports={b for a,b,c in windows[key]}
        denied=sum(c=='DENY' for a,b,c in windows[key])
        for kind,condition,score in [('Possible port scan',len(ports)>=5,70),('Repeated denied traffic',denied>=5,60),('Allowed sensitive port',r['action']=='ALLOW' and port in (22,3389,445),40)]:
            marker=(key,kind)
            if condition and marker not in emitted:
                emitted.add(marker)
                alerts.append(dict(timestamp=r['timestamp'],source=src,destination=dst,reason=kind,risk_score=score,recommendation='Review source context and firewall policy; propose temporary block only after analyst approval' if score>=60 else 'Verify business justification'))
    return alerts
if __name__=='__main__':
    with (ROOT/'traffic.csv').open() as f: alerts=analyze(list(csv.DictReader(f)))
    print(json.dumps(alerts,indent=2))
