import ssl
import threading
import unittest

from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

from aegis.scanner.tcp_scanner import (
    grab_banner,
    identify_service,
    extract_version,
)


CERTS_DIR = Path(__file__).parent / "certs"


class HTTPSHandler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Server", "AegisTestHTTPS/1.0")
        self.end_headers()

    def log_message(self, format, *args):
        pass


class TestHTTPSScanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(
            ("127.0.0.1", 0),
            HTTPSHandler
        )

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(
            certfile=CERTS_DIR / "cert.pem",
            keyfile=CERTS_DIR / "key.pem"
        )

        cls.server.socket = context.wrap_socket(
            cls.server.socket,
            server_side=True
        )

        cls.port = cls.server.server_address[1]

        cls.thread = threading.Thread(
            target=cls.server.serve_forever,
            daemon=True
        )
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_https_service_detection(self):
        self.assertEqual(
            identify_service(443, "HTTP/1.0 200 OK"),
            "HTTPS"
        )

    def test_https_version_extraction(self):
        banner = (
            "HTTP/1.0 200 OK\r\n"
            "Server: AegisTestHTTPS/1.0\r\n"
        )

        self.assertEqual(
            extract_version("HTTPS", banner),
            "AegisTestHTTPS/1.0"
        )

    def test_https_banner(self):
        context = ssl._create_unverified_context()

        with patch(
            "aegis.scanner.tcp_scanner.ssl.create_default_context",
            return_value=context
        ):
            banner = grab_banner(
                "127.0.0.1",
                self.port,
                timeout=3.0,
                use_tls=True
            )

        self.assertIn("HTTP/1.0 200", banner)
        self.assertIn("AegisTestHTTPS/1.0", banner)

    def test_https_untrusted_certificate(self):
        banner = grab_banner(
            "127.0.0.1",
            self.port,
            timeout=3.0,
            use_tls=True
        )

        self.assertEqual(
            banner,
            "No banner available"
        )

    @patch("aegis.scanner.tcp_scanner.socket.create_connection")
    @patch("aegis.scanner.tcp_scanner.ssl.create_default_context")
    def test_https_handshake_failure(
        self,
        mock_context,
        mock_connection
    ):
        mock_socket = MagicMock()

        mock_connection.return_value.__enter__.return_value = (
            mock_socket
        )

        context = MagicMock()
        context.wrap_socket.side_effect = ssl.SSLError(
            "TLS handshake failed"
        )

        mock_context.return_value = context

        banner = grab_banner(
            "127.0.0.1",
            443,
            timeout=3.0,
            use_tls=True
        )

        self.assertEqual(
            banner,
            "No banner available"
        )

        context.wrap_socket.assert_called_once_with(
            mock_socket,
            server_hostname="127.0.0.1"
        )

    @patch("aegis.scanner.tcp_scanner.socket.create_connection")
    @patch("aegis.scanner.tcp_scanner.ssl.create_default_context")
    def test_https_response_reaches_4096_bytes(
        self,
        mock_context,
        mock_connection
    ):
        mock_socket = MagicMock()
        mock_tls_socket = MagicMock()

        mock_connection.return_value.__enter__.return_value = (
            mock_socket
        )

        context = MagicMock()
        context.wrap_socket.return_value.__enter__.return_value = (
            mock_tls_socket
        )

        mock_context.return_value = context

        mock_tls_socket.recv.side_effect = [b"A" * 1024] * 4

        banner = grab_banner(
            "127.0.0.1",
            443,
            timeout=3.0,
            use_tls=True
        )

        self.assertEqual(len(banner), 4096)
        self.assertEqual(mock_tls_socket.recv.call_count, 4)
        mock_tls_socket.recv.assert_called_with(1024)


if __name__ == "__main__":
    unittest.main()
