import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from aegis.reports.html_report import export_html


class TestHTMLReport(unittest.TestCase):

    def test_export_html(self):
        results = [
            {
                "port": 22,
                "state": "OPEN",
                "service": "SSH",
            }
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "report.html"

            result = export_html(
                module="scan",
                target="127.0.0.1",
                results=results,
                output=str(output),
            )

            self.assertEqual(result, str(output))
            self.assertTrue(output.exists())

            content = output.read_text(encoding="utf-8")

            self.assertIn("<!DOCTYPE html>", content)
            self.assertIn("AEGIS", content)
            self.assertIn("127.0.0.1", content)
            self.assertIn("SSH", content)
            self.assertIn("OPEN", content)
            self.assertIn("22", content)

    def test_empty_results(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "empty.html"

            export_html(
                module="scan",
                target="127.0.0.1",
                results=[],
                output=str(output),
            )

            content = output.read_text(encoding="utf-8")

            self.assertIn("No results found.", content)

    def test_create_output_directory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "nested" / "report.html"

            export_html(
                module="dns",
                target="example.com",
                results=[],
                output=str(output),
            )

            self.assertTrue(output.exists())

    def test_escape_html_content(self):
        results = [
            {
                "service": "<script>alert('test')</script>",
            }
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "escape.html"

            export_html(
                module="scan",
                target="example.com",
                results=results,
                output=str(output),
            )

            content = output.read_text(encoding="utf-8")

            self.assertNotIn(
                "<script>alert('test')</script>",
                content,
            )

            self.assertIn("&lt;script&gt;", content)

    def test_empty_module(self):
        with self.assertRaises(ValueError):
            export_html("", "example.com", [], "report.html")

    def test_empty_target(self):
        with self.assertRaises(ValueError):
            export_html("scan", "", [], "report.html")

    def test_invalid_results(self):
        with self.assertRaises(ValueError):
            export_html("scan", "example.com", {}, "report.html")

    def test_empty_output(self):
        with self.assertRaises(ValueError):
            export_html("scan", "example.com", [], "")

    @patch(
        "aegis.reports.html_report.Path.write_text",
        side_effect=OSError("Permission denied"),
    )
    def test_export_html_handles_os_error(self, mock_write):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "report.html"

            with self.assertRaisesRegex(
                ValueError,
                "Unable to export HTML report: Permission denied",
            ):
                export_html(
                    module="scan",
                    target="example.com",
                    results=[],
                    output=str(output),
                )

            mock_write.assert_called_once()


if __name__ == "__main__":
    unittest.main()
