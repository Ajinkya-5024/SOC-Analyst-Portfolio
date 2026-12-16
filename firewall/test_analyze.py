import unittest,csv
from pathlib import Path
from analyze import analyze
class Tests(unittest.TestCase):
    def test_sample(self):
        with Path(__file__).with_name('traffic.csv').open() as f: results=analyze(list(csv.DictReader(f)))
        self.assertEqual({x['reason'] for x in results},{'Possible port scan','Repeated denied traffic','Allowed sensitive port'})
    def test_normal(self):
        self.assertEqual(analyze([dict(timestamp='2026-12-16T10:00:00+00:00',src_ip='192.0.2.1',dst_ip='198.51.100.1',dst_port='443',action='ALLOW')]),[])
if __name__=='__main__': unittest.main()
