import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aegis.incidents import list_incidents, record_incident


class IncidentHistoryTests(unittest.TestCase):
    def test_records_and_reads_incidents(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"AEGIS_STATE_DIR": directory}):
                record = record_incident("host_network", "warning", ["high_syn_recv"])
                self.assertEqual(record["kind"], "host_network")
                self.assertEqual(list_incidents(), [record])
                self.assertEqual(Path(directory, "incidents.jsonl").stat().st_mode & 0o777, 0o600)

    def test_rejects_unknown_kind_and_level(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"AEGIS_STATE_DIR": directory}):
                with self.assertRaises(ValueError):
                    record_incident("unknown", "warning")
                with self.assertRaises(ValueError):
                    record_incident("host_network", "normal")

    def test_limits_returned_records(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"AEGIS_STATE_DIR": directory}):
                for _ in range(4):
                    record_incident("application_traffic", "warning", ["rate"])
                self.assertEqual(len(list_incidents(2)), 2)


if __name__ == "__main__":
    unittest.main()
