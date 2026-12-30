import unittest
from aegis.traffic import Detector
from aegis.mitigation import recommend
class TrafficTests(unittest.TestCase):
    def test_rate_threshold_is_advisory(self):
        d = Detector(3)
        result = d.observe(3)
        self.assertEqual(result['level'], 'warning')
        self.assertEqual(recommend('warning').action, 'rate_limit_review')
if __name__ == '__main__': unittest.main()
