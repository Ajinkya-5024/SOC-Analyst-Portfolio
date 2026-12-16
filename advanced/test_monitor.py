import unittest,json
from pathlib import Path
from monitor import detect,respond
class TestMonitor(unittest.TestCase):
    def test_sample(self):
        alerts=detect(json.loads(Path(__file__).with_name('events.json').read_text()))
        self.assertEqual(len(alerts),4)
        self.assertEqual(respond(alerts[0])['action'],'REVIEW_REQUIRED')
        self.assertEqual(respond(alerts[0],True)['action'],'SIMULATED_ISOLATION')
    def test_normal(self):
        self.assertEqual(detect([{'host':'LAB','kind':'process'}]),[])
if __name__=='__main__': unittest.main()
