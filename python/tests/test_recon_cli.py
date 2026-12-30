import sys
import unittest

from unittest.mock import patch

import aegis.main as aegis_main


class TestReconCLI(unittest.TestCase):

    @patch("aegis.main.export_reports")
    @patch("aegis.main.run_recon")
    @patch("aegis.main.load_wordlist")
    @patch(
        "sys.argv",
        [
            "aegis",
            "recon",
            "--target",
            "example.com",
            "--workers",
            "5",
        ],
    )
    def test_recon_command(self, mock_wordlist, mock_recon, mock_export):
        mock_recon.return_value = [
            {
                "module": "dns",
                "status": "SUCCESS",
                "target": "example.com",
                "details": "DNS records found.",
                "error": "",
            },
            {
                "module": "tls",
                "status": "SUCCESS",
                "target": "example.com",
                "details": "TLSv1.3",
                "error": "",
            },
        ]

        with patch("sys.stdout"):
            aegis_main.main()

        mock_wordlist.assert_not_called()
        mock_recon.assert_called_once_with(
            "example.com",
            wordlist=None,
            max_workers=5,
        )
        mock_export.assert_called_once()

    @patch("aegis.main.export_reports")
    @patch("aegis.main.run_recon")
    @patch("aegis.main.load_wordlist")
    @patch(
        "sys.argv",
        [
            "aegis",
            "recon",
            "--target",
            "example.com",
            "--wordlist",
            "custom.txt",
            "--output",
            "recon.json",
            "--html",
            "recon.html",
        ],
    )
    def test_recon_with_wordlist_and_reports(
        self,
        mock_wordlist,
        mock_recon,
        mock_export,
    ):
        mock_wordlist.return_value = ["www", "mail"]
        mock_recon.return_value = [
            {
                "module": "dns",
                "status": "SUCCESS",
                "target": "example.com",
                "details": "DNS records found.",
                "error": "",
            },
        ]

        with patch("sys.stdout"):
            aegis_main.main()

        mock_wordlist.assert_called_once_with("custom.txt")
        mock_recon.assert_called_once_with(
            "example.com",
            wordlist=["www", "mail"],
            max_workers=10,
        )
        mock_export.assert_called_once()

        export_args = mock_export.call_args.args

        self.assertEqual(export_args[1], "recon")
        self.assertEqual(export_args[2], "example.com")

    @patch("aegis.main.export_reports")
    @patch("aegis.main.run_recon")
    @patch(
        "sys.argv",
        [
            "aegis",
            "recon",
            "--target",
            "example.com",
        ],
    )
    def test_recon_exits_with_error_when_module_fails(
        self,
        mock_recon,
        mock_export,
    ):
        mock_recon.return_value = [
            {
                "module": "dns",
                "status": "SUCCESS",
                "target": "example.com",
                "details": "DNS records found.",
                "error": "",
            },
            {
                "module": "email",
                "status": "ERROR",
                "target": "example.com",
                "details": "",
                "error": "DNS resolver failure.",
            },
        ]

        with patch("sys.stdout"):
            with self.assertRaises(SystemExit) as error:
                aegis_main.main()

        self.assertEqual(error.exception.code, 1)
        mock_export.assert_called_once()


if __name__ == "__main__":
    unittest.main()
