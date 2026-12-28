
import socket
import threading
import unittest

from aegis.scanner.tcp_scanner import (
    grab_banner,
    identify_service,
    extract_version,
    parse_mysql_handshake,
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


if __name__ == "__main__":
    unittest.main()

