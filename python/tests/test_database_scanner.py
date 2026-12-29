
import socket
import threading
import unittest

from unittest.mock import patch

from aegis.scanner.tcp_scanner import (
    grab_banner,
    identify_service,
    extract_version,
    parse_mysql_handshake,
    build_postgresql_startup_message,
    parse_postgresql_response,
)


class MockTCPServer:

    def __init__(self, handler):
        self.handler = handler

        self.server = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        self.server.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

        self.server.bind(("127.0.0.1", 0))
        self.server.listen(5)

        self.port = self.server.getsockname()[1]

        self.thread = threading.Thread(
            target=self._serve,
            daemon=True
        )

        self.thread.start()

    def _serve(self):
        try:
            while True:
                conn, _ = self.server.accept()

                with conn:
                    conn.settimeout(3)
                    self.handler(conn)

        except OSError:
            pass

    def close(self):
        self.server.close()
        self.thread.join(timeout=2)


def redis_handler(response):
    def handler(conn):
        request = conn.recv(4096)

        if request:
            conn.sendall(response)

    return handler


def mysql_handshake(version):
    version_bytes = version.encode() + b"\x00"

    payload = (
        b"\x0a"
        + version_bytes
        + b"\x01\x02\x03\x04"
        + b"\x00"
    )

    header = (
        len(payload).to_bytes(3, "little")
        + b"\x00"
    )

    return header + payload


def mysql_handler(conn):
    conn.sendall(
        mysql_handshake("8.0.36")
    )


def postgresql_message(message_type, payload):
    length = len(payload) + 4

    return (
        message_type
        + length.to_bytes(4, "big")
        + payload
    )


def postgresql_response(version="16.2"):
    authentication_ok = postgresql_message(
        b"R",
        (0).to_bytes(4, "big")
    )

    parameter_status = postgresql_message(
        b"S",
        b"server_version\x00" + version.encode() + b"\x00"
    )

    ready_for_query = postgresql_message(
        b"Z",
        b"I"
    )

    return (
        authentication_ok
        + parameter_status
        + ready_for_query
    )


def postgresql_handler(conn):
    header = conn.recv(4)

    if len(header) != 4:
        return

    message_length = int.from_bytes(header, "big")

    if message_length < 8:
        return

    remaining = message_length - 4
    received = bytearray()

    while len(received) < remaining:
        chunk = conn.recv(remaining - len(received))

        if not chunk:
            return

        received.extend(chunk)

    conn.sendall(postgresql_response())


class TestRedisScanner(unittest.TestCase):

    def test_redis_ping(self):
        server = MockTCPServer(
            redis_handler(b"+PONG\r\n")
        )

        try:
            banner = grab_banner(
                "127.0.0.1",
                server.port,
                timeout=2
            )

            self.assertEqual(banner, "+PONG")

            self.assertEqual(
                identify_service(server.port, banner),
                "Redis"
            )

        finally:
            server.close()

    def test_redis_noauth(self):
        server = MockTCPServer(
            redis_handler(
                b"-NOAUTH Authentication required.\r\n"
            )
        )

        try:
            banner = grab_banner(
                "127.0.0.1",
                server.port,
                timeout=2
            )

            self.assertTrue(
                banner.startswith("-NOAUTH")
            )

            self.assertEqual(
                identify_service(server.port, banner),
                "Redis"
            )

        finally:
            server.close()

    def test_redis_empty_response(self):
        server = MockTCPServer(
            lambda conn: None
        )

        try:
            with patch(
                "aegis.scanner.tcp_scanner.REDIS_PORTS",
                {server.port}
            ):
                banner = grab_banner(
                    "127.0.0.1",
                    server.port,
                    timeout=2
                )

            self.assertEqual(
                banner,
                "No banner available"
            )

        finally:
            server.close()


class TestMySQLScanner(unittest.TestCase):

    def test_mysql_handshake_version(self):
        handshake = mysql_handshake("8.0.36")

        result = parse_mysql_handshake(handshake)

        self.assertEqual(
            result,
            "MySQL 8.0.36"
        )

    def test_mysql_service_identification(self):
        self.assertEqual(
            identify_service(
                3306,
                "MySQL 8.0.36"
            ),
            "MySQL"
        )

    def test_mysql_version_extraction(self):
        self.assertEqual(
            extract_version(
                "MySQL",
                "MySQL 8.0.36"
            ),
            "8.0.36"
        )

    def test_invalid_mysql_handshake(self):
        self.assertEqual(
            parse_mysql_handshake(b"invalid"),
            "No banner available"
        )

    def test_mysql_wrong_protocol_version(self):
        payload = b"\x09" + b"8.0.36\x00"
        header = len(payload).to_bytes(3, "little") + b"\x00"

        self.assertEqual(
            parse_mysql_handshake(header + payload),
            "No banner available"
        )

    def test_mysql_version_without_terminator(self):
        payload = b"\x0a" + b"8.0.36"
        header = len(payload).to_bytes(3, "little") + b"\x00"

        self.assertEqual(
            parse_mysql_handshake(header + payload),
            "No banner available"
        )

    def test_mysql_empty_version(self):
        payload = b"\x0a\x00"
        header = len(payload).to_bytes(3, "little") + b"\x00"

        self.assertEqual(
            parse_mysql_handshake(header + payload),
            "No banner available"
        )

    def test_mysql_truncated_handshake(self):
        payload = b"\x0a8.0.36\x00"
        declared_length = len(payload) + 10

        header = (
            declared_length.to_bytes(3, "little")
            + b"\x00"
        )

        self.assertEqual(
            parse_mysql_handshake(header + payload),
            "No banner available"
        )

    def test_mysql_banner_integration(self):
        server = MockTCPServer(mysql_handler)

        try:
            banner = grab_banner(
                "127.0.0.1",
                server.port,
                timeout=2
            )

            self.assertEqual(
                banner,
                "MySQL 8.0.36"
            )

        finally:
            server.close()

    def test_mysql_empty_response(self):
        server = MockTCPServer(
            lambda conn: None
        )

        try:
            with patch(
                "aegis.scanner.tcp_scanner.MYSQL_PORTS",
                {server.port}
            ):
                banner = grab_banner(
                    "127.0.0.1",
                    server.port,
                    timeout=2
                )

            self.assertEqual(
                banner,
                "No banner available"
            )

        finally:
            server.close()


class TestPostgreSQLScanner(unittest.TestCase):

    def test_postgresql_startup_message(self):
        message = build_postgresql_startup_message()

        length = int.from_bytes(message[:4], "big")
        protocol = int.from_bytes(message[4:8], "big")

        self.assertEqual(length, len(message))
        self.assertEqual(protocol, 196608)
        self.assertIn(b"user\x00aegis\x00", message)
        self.assertIn(b"database\x00postgres\x00", message)

    def test_postgresql_response_version(self):
        response = postgresql_response("16.2")

        self.assertEqual(
            parse_postgresql_response(response),
            "PostgreSQL 16.2"
        )

    def test_postgresql_response_without_version(self):
        response = postgresql_message(
            b"R",
            (0).to_bytes(4, "big")
        )

        self.assertEqual(
            parse_postgresql_response(response),
            "PostgreSQL"
        )

    def test_postgresql_response_with_unknown_parameter(self):
        response = postgresql_message(
            b"S",
            b"application_name\x00aegis\x00"
        )

        self.assertEqual(
            parse_postgresql_response(response),
            "PostgreSQL"
        )

    def test_invalid_postgresql_response(self):
        self.assertEqual(
            parse_postgresql_response(b"invalid"),
            "No banner available"
        )

    def test_postgresql_invalid_message_length(self):
        response = b"R" + (3).to_bytes(4, "big")

        self.assertEqual(
            parse_postgresql_response(response),
            "No banner available"
        )

    def test_postgresql_unknown_message_type(self):
        response = postgresql_message(
            b"X",
            b"test"
        )

        self.assertEqual(
            parse_postgresql_response(response),
            "No banner available"
        )

    def test_postgresql_incomplete_header(self):
        response = b"R\x00\x00"

        self.assertEqual(
            parse_postgresql_response(response),
            "No banner available"
        )

    def test_postgresql_truncated_message(self):
        response = (
            b"S"
            + (20).to_bytes(4, "big")
            + b"server_version\x00"
        )

        self.assertEqual(
            parse_postgresql_response(response),
            "No banner available"
        )

    def test_postgresql_service_identification(self):
        self.assertEqual(
            identify_service(5432, "PostgreSQL 16.2"),
            "PostgreSQL"
        )

    def test_postgresql_unknown_without_banner(self):
        self.assertEqual(
            identify_service(5432, "No banner available"),
            "UNKNOWN"
        )

    def test_postgresql_version_extraction(self):
        self.assertEqual(
            extract_version(
                "PostgreSQL",
                "PostgreSQL 16.2"
            ),
            "16.2"
        )

    def test_postgresql_banner_integration(self):
        server = MockTCPServer(postgresql_handler)

        try:
            banner = grab_banner(
                "127.0.0.1",
                server.port,
                timeout=2,
                use_postgresql=True
            )

            self.assertEqual(
                banner,
                "PostgreSQL 16.2"
            )

        finally:
            server.close()

    def test_postgresql_empty_response(self):
        server = MockTCPServer(
            lambda conn: None
        )

        try:
            banner = grab_banner(
                "127.0.0.1",
                server.port,
                timeout=2,
                use_postgresql=True
            )

            self.assertEqual(
                banner,
                "No banner available"
            )

        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()

