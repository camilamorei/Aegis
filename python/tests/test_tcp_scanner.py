
import errno
import socket
import sys
import threading
import unittest

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock, patch

from aegis.scanner.tcp_scanner import (
    DEFAULT_TIMEOUT,
    identify_service,
    extract_version,
    check_port,
    get_port_state,
    scan_ports,
    grab_banner,
)


class AegisHTTPHandler(BaseHTTPRequestHandler):

    server_version = "AegisTestHTTP/1.0"
    sys_version = ""

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def log_message(self, format, *args):
        pass


class TestServiceIdentification(unittest.TestCase):

    def test_identify_http(self):
        self.assertEqual(identify_service(8081, "HTTP/1.0 200 OK"), "HTTP")

    def test_identify_ssh(self):
        self.assertEqual(identify_service(22, "SSH-2.0-OpenSSH_9.9"), "SSH")

    def test_identify_unknown(self):
        self.assertEqual(
            identify_service(9999, "No banner available"),
            "UNKNOWN",
        )


class TestVersionExtraction(unittest.TestCase):

    def test_extract_http_version(self):
        banner = (
            "HTTP/1.0 200 OK\r\n"
            "Server: SimpleHTTP/0.6 Python/3.14.10\r\n"
            "Content-Type: text/html\r\n"
        )
        self.assertEqual(
            extract_version("HTTP", banner),
            "SimpleHTTP/0.6 Python/3.14.10",
        )

    def test_extract_ssh_version(self):
        self.assertEqual(
            extract_version("SSH", "SSH-2.0-OpenSSH_9.9"),
            "SSH-2.0-OpenSSH_9.9",
        )

    def test_unknown_version(self):
        self.assertEqual(
            extract_version("UNKNOWN", "No banner available"),
            "Unknown",
        )


class TestPortScannerValidation(unittest.TestCase):

    def test_invalid_start_port(self):
        with self.assertRaises(ValueError):
            scan_ports("127.0.0.1", 0, 100)

    def test_invalid_end_port(self):
        with self.assertRaises(ValueError):
            scan_ports("127.0.0.1", 1, 65536)

    def test_invalid_port_range(self):
        with self.assertRaises(ValueError):
            scan_ports("127.0.0.1", 100, 1)

    def test_invalid_target(self):
        with self.assertRaises(ValueError):
            scan_ports("invalid-ip", 1, 100)

    def test_zero_workers(self):
        with self.assertRaises(ValueError):
            scan_ports("127.0.0.1", 1, 100, workers=0)

    def test_too_many_workers(self):
        with self.assertRaises(ValueError):
            scan_ports("127.0.0.1", 1, 100, workers=201)

    def test_zero_timeout(self):
        with self.assertRaises(ValueError):
            scan_ports("127.0.0.1", 1, 100, timeout=0)

    def test_negative_timeout(self):
        with self.assertRaises(ValueError):
            scan_ports("127.0.0.1", 1, 100, timeout=-1)


class TestCheckPort(unittest.TestCase):

    @patch("aegis.scanner.tcp_scanner.socket.socket")
    def test_open_port(self, mock_socket_factory):
        mock_socket = mock_socket_factory.return_value.__enter__.return_value
        mock_socket.connect_ex.return_value = 0

        result = check_port("127.0.0.1", 8080)

        self.assertTrue(result)
        mock_socket.settimeout.assert_called_once_with(DEFAULT_TIMEOUT)
        mock_socket.connect_ex.assert_called_once_with(("127.0.0.1", 8080))

    @patch("aegis.scanner.tcp_scanner.socket.socket")
    def test_closed_port(self, mock_socket_factory):
        mock_socket = mock_socket_factory.return_value.__enter__.return_value
        mock_socket.connect_ex.return_value = 111

        self.assertFalse(check_port("127.0.0.1", 8080))

    @patch("aegis.scanner.tcp_scanner.socket.socket")
    def test_socket_error(self, mock_socket_factory):
        mock_socket = mock_socket_factory.return_value.__enter__.return_value
        mock_socket.connect_ex.side_effect = OSError("Connection failed")

        self.assertFalse(check_port("127.0.0.1", 8080))


@unittest.skipUnless(sys.platform == "linux", "forces a Linux behaviour")
class TestSelfConnect(unittest.TestCase):

    def test_self_connect_is_reported_as_closed(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]

        class SelfConnectingSocket(socket.socket):
            def connect_ex(self, address):
                # Force source port == destination port.
                self.bind(address)
                return super().connect_ex(address)

        with patch(
            "aegis.scanner.tcp_scanner.socket.socket",
            SelfConnectingSocket,
        ):
            self.assertEqual(get_port_state("127.0.0.1", port), "CLOSED")


class TestScanPortsResults(unittest.TestCase):

    @patch("aegis.scanner.tcp_scanner.grab_banner")
    @patch("aegis.scanner.tcp_scanner.get_port_state")
    def test_results_are_sorted(self, mock_state, mock_grab_banner):
        mock_state.return_value = "OPEN"
        mock_grab_banner.return_value = "No banner available"

        results = scan_ports("127.0.0.1", 8000, 8002, workers=3)

        self.assertEqual(
            [result["port"] for result in results],
            [8000, 8001, 8002],
        )

    @patch("aegis.scanner.tcp_scanner.grab_banner")
    @patch("aegis.scanner.tcp_scanner.get_port_state")
    def test_banner_is_limited_to_150_characters(
        self, mock_state, mock_grab_banner
    ):
        mock_state.return_value = "OPEN"
        mock_grab_banner.return_value = "A" * 200

        results = scan_ports("127.0.0.1", 8000, 8000)

        self.assertEqual(len(results), 1)
        self.assertEqual(len(results[0]["banner"]), 150)

    @patch("aegis.scanner.tcp_scanner.grab_banner")
    @patch("aegis.scanner.tcp_scanner.get_port_state")
    def test_non_open_ports_are_reported_without_banner_grab(
        self, mock_state, mock_grab_banner
    ):
        states = {8000: "CLOSED", 8001: "FILTERED", 8002: "ERROR"}
        mock_state.side_effect = lambda target, port, timeout: states[port]

        results = scan_ports("127.0.0.1", 8000, 8002, workers=3)

        self.assertEqual(
            results,
            [
                {
                    "port": port,
                    "state": state,
                    "service": "UNKNOWN",
                    "version": "Unknown",
                    "banner": "No banner available",
                }
                for port, state in states.items()
            ],
        )
        mock_grab_banner.assert_not_called()


class TestGetPortState(unittest.TestCase):

    @patch("aegis.scanner.tcp_scanner.socket.socket")
    def test_connect_codes(self, mock_socket_factory):
        mock_socket = mock_socket_factory.return_value.__enter__.return_value
        cases = [
            (0, "OPEN"),
            (errno.ECONNREFUSED, "CLOSED"),
            (errno.ETIMEDOUT, "FILTERED"),
            (errno.EAGAIN, "FILTERED"),
            (errno.EHOSTUNREACH, "ERROR"),
            (errno.ENETUNREACH, "ERROR"),
            (10061, "CLOSED"),
            (10035, "FILTERED"),
            (10060, "FILTERED"),
        ]

        for code, state in cases:
            with self.subTest(code=code):
                mock_socket.connect_ex.return_value = code
                self.assertEqual(get_port_state("127.0.0.1", 80), state)

    @patch("aegis.scanner.tcp_scanner.socket.socket")
    def test_raised_errors(self, mock_socket_factory):
        mock_socket = mock_socket_factory.return_value.__enter__.return_value
        cases = [
            (TimeoutError(), "FILTERED"),
            (OSError(errno.ECONNREFUSED, "refused"), "CLOSED"),
            (OSError(errno.EMFILE, "too many open files"), "ERROR"),
        ]

        for error, state in cases:
            with self.subTest(error=error):
                mock_socket.connect_ex.side_effect = error
                self.assertEqual(get_port_state("127.0.0.1", 80), state)


class TestGrabBanner(unittest.TestCase):

    def test_spontaneous_banner(self):
        expected_banner = "SSH-2.0-TestServer_1.0"
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def send_banner():
            connection, _ = server.accept()
            with connection:
                connection.sendall(expected_banner.encode())

        thread = threading.Thread(target=send_banner, daemon=True)
        thread.start()

        try:
            banner = grab_banner("127.0.0.1", port, timeout=2)
            self.assertEqual(banner, expected_banner)
        finally:
            server.close()
            thread.join(timeout=2)

    def test_timeout_falls_back_to_http_probe(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        received_request = []

        def handle_connection():
            connection, _ = server.accept()
            with connection:
                connection.settimeout(2)
                request = connection.recv(4096)
                received_request.append(request)
                connection.sendall(
                    b"HTTP/1.0 200 OK\r\n"
                    b"Server: AegisFallbackTest/1.0\r\n"
                    b"Content-Length: 0\r\n\r\n"
                )

        thread = threading.Thread(target=handle_connection, daemon=True)
        thread.start()

        try:
            banner = grab_banner("127.0.0.1", port, timeout=0.2)
            self.assertIn("HTTP/1.0 200 OK", banner)
            self.assertIn("Server: AegisFallbackTest/1.0", banner)
            self.assertEqual(len(received_request), 1)
            self.assertIn(b"HEAD / HTTP/1.0", received_request[0])
        finally:
            server.close()
            thread.join(timeout=2)

    def test_empty_response_returns_no_banner(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def close_connection():
            connection, _ = server.accept()
            connection.close()

        thread = threading.Thread(target=close_connection, daemon=True)
        thread.start()

        try:
            banner = grab_banner("127.0.0.1", port, timeout=2)
            self.assertEqual(banner, "No banner available")
        finally:
            server.close()
            thread.join(timeout=2)

    @patch("aegis.scanner.tcp_scanner.socket.create_connection")
    def test_connection_error_returns_no_banner(self, mock_connection):
        mock_connection.side_effect = OSError("Connection refused")

        banner = grab_banner("127.0.0.1", 80)

        self.assertEqual(banner, "No banner available")

    @patch("aegis.scanner.tcp_scanner.socket.create_connection")
    def test_http_response_reaches_4096_bytes(self, mock_connection):
        mock_socket = MagicMock()
        mock_connection.return_value.__enter__.return_value = mock_socket

        mock_socket.recv.side_effect = [b"A" * 1024] * 4

        banner = grab_banner(
            "127.0.0.1",
            8080,
            timeout=3.0,
            use_tls=False,
        )

        self.assertEqual(len(banner), 4096)
        self.assertEqual(mock_socket.recv.call_count, 4)
        mock_socket.recv.assert_called_with(1024)


class TestTCPScannerIntegration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            AegisHTTPHandler,
        )
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(
            target=cls.server.serve_forever,
            daemon=True,
        )
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def test_scan_http_server(self):
        results = scan_ports(
            "127.0.0.1",
            self.port,
            self.port,
        )

        self.assertEqual(len(results), 1)
        result = results[0]

        self.assertEqual(result["port"], self.port)
        self.assertEqual(result["state"], "OPEN")
        self.assertEqual(result["service"], "HTTP")
        self.assertEqual(result["version"], "AegisTestHTTP/1.0")
        self.assertIn("HTTP/1.0 200 OK", result["banner"])


if __name__ == "__main__":
    unittest.main()

