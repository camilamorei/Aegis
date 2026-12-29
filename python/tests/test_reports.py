import json
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from aegis.reports.json_report import export_json


class TestJSONReport(unittest.TestCase):

    def test_export_json(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "report.json"

            results = [
                {
                    "subdomain": "www.example.com",
                    "ipv4": "192.0.2.1",
                    "ipv6": "No IPv6",
                }
            ]

            export_json(
                module="subdomains",
                target="example.com",
                results=results,
                output=str(output),
            )

            self.assertTrue(output.exists())

            with output.open(encoding="utf-8") as file:
                report = json.load(file)

            self.assertEqual(report["tool"], "Aegis")
            self.assertEqual(report["module"], "subdomains")
            self.assertEqual(report["target"], "example.com")
            self.assertEqual(report["total_results"], 1)
            self.assertEqual(report["results"], results)
            self.assertIn("generated_at", report)

    def test_create_output_directory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "nested" / "report.json"

            export_json(
                module="dns",
                target="example.com",
                results=[],
                output=str(output),
            )

            self.assertTrue(output.exists())

    def test_empty_module(self):
        with self.assertRaises(ValueError):
            export_json("", "example.com", [], "report.json")

    def test_empty_target(self):
        with self.assertRaises(ValueError):
            export_json("dns", "", [], "report.json")

    def test_invalid_results(self):
        with self.assertRaises(ValueError):
            export_json("dns", "example.com", {}, "report.json")

    def test_empty_output(self):
        with self.assertRaises(ValueError):
            export_json("dns", "example.com", [], "")

    @patch("aegis.reports.json_report.Path.open", side_effect=OSError("Permission denied"))
    def test_export_json_handles_os_error(self, mock_open):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "report.json"

            with self.assertRaisesRegex(
                ValueError,
                "Unable to export report: Permission denied",
            ):
                export_json(
                    module="dns",
                    target="example.com",
                    results=[],
                    output=str(output),
                )

            mock_open.assert_called_once()


if __name__ == "__main__":
    unittest.main()
