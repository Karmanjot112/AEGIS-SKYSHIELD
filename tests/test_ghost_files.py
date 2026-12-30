import tempfile
import unittest
from pathlib import Path
from aegis.ghost_files import write_baseline, compare_baseline

class GhostFilesTests(unittest.TestCase):
    def test_detects_modification(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / 'decoys'
            root.mkdir()
            target = root / 'notice.txt'
            target.write_text('baseline', encoding='utf-8')
            baseline = Path(temp) / 'baseline.json'
            write_baseline([root], baseline)
            target.write_text('changed', encoding='utf-8')
            changes = compare_baseline(baseline, [root])
            self.assertEqual(changes[0]['event'], 'modified')

if __name__ == '__main__':
    unittest.main()
