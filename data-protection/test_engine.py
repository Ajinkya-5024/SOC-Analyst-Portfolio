import unittest
from engine import Protection
class TestProtection(unittest.TestCase):
    def test_quarantine(self):
        p=Protection()
        e=dict(time='2026-12-16T10:00:00+00:00',user='guest',session='s1',type='read',authorized=False)
        self.assertEqual(p.process(e)['decision'],'DENY')
        self.assertEqual(p.process(dict(e,authorized=True))['decision'],'DENY')
    def test_normal(self):
        self.assertEqual(Protection().process(dict(time='2026-12-16T10:00:00+00:00',user='staff',session='s2',type='read',authorized=True))['decision'],'ALLOW')
    def test_export(self):
        p=Protection()
        e=dict(time='2026-12-16T10:00:00+00:00',user='staff',session='s3',type='export',authorized=True,bytes=6000000)
        self.assertEqual(p.process(e)['decision'],'ALLOW')
        self.assertEqual(p.process(e)['decision'],'DENY')
if __name__=='__main__': unittest.main()
