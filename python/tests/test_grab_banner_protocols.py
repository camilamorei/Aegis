import socket
import unittest

from unittest.mock import MagicMock, patch

from aegis.scanner.tcp_scanner import (
    grab_banner,
    build_postgresql_startup_message,
)


class TestGrabBannerProtocols(unittest.TestCase):

    @patch("aegis.scanner.tcp_scanner.socket.create_connection")
    def test_postgresql_banner(self, mock_connection):
        sock = MagicMock()
        mock_connection.return_value.__enter__.return_value = sock

        payload = b"server_version\x0016.2\x00\x00"
        response = (
            b"S"
            + (len(payload) + 4).to_bytes(4, "big")
            + payload
        )
        sock.recv.return_value = response

        result = grab_banner(
            "127.0.0.1",
            5432,
        )

        self.assertEqual(result, "PostgreSQL 16.2")
        sock.sendall.assert_called_once_with(
            build_postgresql_startup_message()
        )

    @patch("aegis.scanner.tcp_scanner.socket.create_connection")
    def test_postgresql_empty_response(self, mock_connection):
        sock = MagicMock()
        mock_connection.return_value.__enter__.return_value = sock
        sock.recv.return_value = b""

        result = grab_banner("127.0.0.1", 5432)

        self.assertEqual(result, "No banner available")

    @patch("aegis.scanner.tcp_scanner.socket.create_connection")
    def test_redis_banner(self, mock_connection):
        sock = MagicMock()
        mock_connection.return_value.__enter__.return_value = sock
        sock.recv.return_value = b"+PONG\r\n"

        result = grab_banner("127.0.0.1", 6379)

        self.assertEqual(result, "+PONG")
        sock.sendall.assert_called_once_with(
            b"*1\r\n$4\r\nPING\r\n"
        )

    @patch("aegis.scanner.tcp_scanner.socket.create_connection")
    def test_redis_empty_response(self, mock_connection):
        sock = MagicMock()
        mock_connection.return_value.__enter__.return_value = sock
        sock.recv.return_value = b""

        result = grab_banner("127.0.0.1", 6379)

        self.assertEqual(result, "No banner available")

    @patch("aegis.scanner.tcp_scanner.socket.create_connection")
    def test_mysql_banner(self, mock_connection):
        sock = MagicMock()
        mock_connection.return_value.__enter__.return_value = sock

        payload = b"\x0a8.0.36\x00"
        response = (
            len(payload).to_bytes(3, "little")
            + b"\x00"
            + payload
        )
        sock.recv.return_value = response

        result = grab_banner("127.0.0.1", 3306)

        self.assertEqual(result, "MySQL 8.0.36")

    @patch("aegis.scanner.tcp_scanner.socket.create_connection")
    def test_mysql_empty_response(self, mock_connection):
        sock = MagicMock()
        mock_connection.return_value.__enter__.return_value = sock
        sock.recv.return_value = b""

        result = grab_banner("127.0.0.1", 3306)

        self.assertEqual(result, "No banner available")

    @patch("aegis.scanner.tcp_scanner.ssl.create_default_context")
    @patch("aegis.scanner.tcp_scanner.socket.create_connection")
    def test_https_banner(self, mock_connection, mock_ssl_context):
        sock = MagicMock()
        mock_connection.return_value.__enter__.return_value = sock

        tls_sock = MagicMock()
        mock_ssl_context.return_value.wrap_socket.return_value.__enter__.return_value = tls_sock
        tls_sock.recv.side_effect = [
            b"HTTP/1.1 200 OK\r\nServer: TestTLS/1.0\r\n\r\n",
            b"",
        ]

        result = grab_banner(
            "127.0.0.1",
            443,
            use_tls=True,
        )

        self.assertIn("HTTP/1.1 200 OK", result)
        self.assertIn("Server: TestTLS/1.0", result)
        tls_sock.sendall.assert_called_once()
        mock_ssl_context.return_value.wrap_socket.assert_called_once_with(
            sock,
            server_hostname="127.0.0.1",
        )

    @patch("aegis.scanner.tcp_scanner.ssl.create_default_context")
    @patch("aegis.scanner.tcp_scanner.socket.create_connection")
    def test_https_empty_response(self, mock_connection, mock_ssl_context):
        sock = MagicMock()
        mock_connection.return_value.__enter__.return_value = sock

        tls_sock = MagicMock()
        mock_ssl_context.return_value.wrap_socket.return_value.__enter__.return_value = tls_sock
        tls_sock.recv.return_value = b""

        result = grab_banner(
            "127.0.0.1",
            443,
            use_tls=True,
        )

        self.assertEqual(result, "No banner available")


if __name__ == "__main__":
    unittest.main()
