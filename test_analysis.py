import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from analysis_rules import check_advisories
from gitguard import docker_scan, IMAGE, local_snapshot
from worker import contextual_checks


class AnalysisTests(unittest.TestCase):
    def test_context(self):
        self.assertEqual(list(contextual_checks(Path("demo.py"), '# eval(value)')), [])
        self.assertEqual(list(contextual_checks(Path("SKILL.md"), "allowed-tools: Bash")), [])
        self.assertEqual(list(contextual_checks(Path("SKILL.md"),
                         "---\nallowed-tools:\n  - Write\n---")), [("broad-tools", 3)])

    @patch("analysis_rules.urlopen")
    def test_advisory(self, fetch):
        fetch.return_value.__enter__.return_value.read.return_value = json.dumps(
            {"results": [{"vulns": [{"id": "TEST-1"}]}]})
        report = {"findings": []}
        check_advisories(report, [["sample", "1.0", "requirements.txt", 2]])
        self.assertEqual(report["findings"][0]["rule"], "osv/TEST-1")

    def test_semgrep(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "example.py").write_text(
                "import requests\nrequests.get(url, verify=False)\neval(value)")
            (root / "requirements.txt").write_text("sample==1.0")
            result = docker_scan(IMAGE, local_snapshot(root)[1])
            self.assertTrue(result["complete"], result)
            self.assertEqual(result["pins"][0][:2], ["sample", "1.0"])
            self.assertEqual({hit["rule"] for hit in result["findings"]},
                             {"unverified-tls", "dynamic-python"})
