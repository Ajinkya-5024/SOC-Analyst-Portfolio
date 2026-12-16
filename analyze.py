import csv,json
from pathlib import Path
from collections import defaultdict
from datetime import datetime,timedelta
root=Path(__file__).resolve().parent
rows=list(csv.DictReader((root/'data/windows.csv').open()))
failures=defaultdict(list); findings=[]
for r in sorted(rows,key=lambda r:r['timestamp']):
 t=datetime.fromisoformat(r['timestamp'].replace('Z','+00:00')); key=(r['src_ip'],r['user'],r['host'])
 failures[key]=[x for x in failures[key] if t-x<=timedelta(minutes=5)]
 if r['event_id']=='4625':
  failures[key].append(t)
  if len(failures[key])==5: findings.append({'type':'Repeated failures','key':key,'time':r['timestamp'],'severity':'medium'})
 elif r['event_id']=='4624' and len(failures[key])>=5:
  findings.append({'type':'Success after failures','key':key,'time':r['timestamp'],'severity':'high','note':'Suspicious, not proof of compromise'})
(root/'output').mkdir(exist_ok=True)
(root/'output/findings.json').write_text(json.dumps(findings,indent=2))
print(json.dumps(findings,indent=2))
