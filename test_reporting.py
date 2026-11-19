import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import reporting


class ReportTests(unittest.TestCase):
    def test_record_compare_and_export(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, LOCALAPPDATA=folder):
            base = dict(source="<script>", complete=True, verdict="No findings", findings=[])
            old = reporting.record(base.copy())
            hit = dict(file="<input>", line=3, rule="demo", severity="medium", explanation="Review")
            new = reporting.record(dict(base, findings=[hit], verdict="Review required"))
            self.assertEqual(reporting.list_scans()[0]["scan_id"], new["scan_id"])
            self.assertEqual(reporting.compare(old["scan_id"], new["scan_id"])["added"], [hit])
            path = Path(folder) / "report.html"
            reporting.write_html(new, path)
            page = path.read_text(encoding="utf-8")
            self.assertNotIn("<script>", page)
            self.assertIn("&lt;input&gt;", page)
            with self.assertRaises(FileExistsError):
                reporting.write_html(new, path)
