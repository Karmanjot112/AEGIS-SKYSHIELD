import tempfile
import unittest
from pathlib import Path

from aegis.ghost_files import write_baseline, compare_baseline


class GhostFilesTests(unittest.TestCase):
    def test_detects_modification(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "decoys"
            root.mkdir()
            target = root / "notice.txt"
            target.write_text("baseline", encoding="utf-8")
            baseline = Path(temp) / "baseline.json"
            write_baseline([root], baseline)
            target.write_text("changed", encoding="utf-8")
            changes = compare_baseline(baseline, [root])
            self.assertEqual(changes[0]["event"], "modified")

    def test_detects_added_and_removed_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "decoys"
            root.mkdir()
            removed = root / "old.txt"
            removed.write_text("old", encoding="utf-8")
            baseline = Path(temp) / "baseline.json"
            write_baseline([root], baseline)
            removed.unlink()
            (root / "new.txt").write_text("new", encoding="utf-8")
            changes = compare_baseline(baseline, [root])
            self.assertEqual({item["event"] for item in changes}, {"added", "removed"})

    def test_clean_baseline_returns_no_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "decoys"
            root.mkdir()
            (root / "notice.txt").write_text("stable", encoding="utf-8")
            baseline = Path(temp) / "baseline.json"
            write_baseline([root], baseline)
            self.assertEqual(compare_baseline(baseline, [root]), [])


if __name__ == "__main__":
    unittest.main()
