import unittest

from aegis.scanner.tcp_scanner import (
    build_postgresql_startup_message,
    parse_mysql_handshake,
    parse_postgresql_response,
)


class TestMySQLHandshake(unittest.TestCase):

    def test_valid_handshake(self):
        payload = b"\x0a8.0.36\x00"
        packet = (
            len(payload).to_bytes(3, "little")
            + b"\x00"
            + payload
        )

        self.assertEqual(
            parse_mysql_handshake(packet),
            "MySQL 8.0.36",
        )

    def test_short_data(self):
        self.assertEqual(
            parse_mysql_handshake(b""),
            "No banner available",
        )

    def test_incomplete_packet(self):
        packet = b"\x10\x00\x00\x00"

        self.assertEqual(
            parse_mysql_handshake(packet),
            "No banner available",
        )

    def test_invalid_protocol_version(self):
        payload = b"\x098.0.36\x00"
        packet = (
            len(payload).to_bytes(3, "little")
            + b"\x00"
            + payload
        )

        self.assertEqual(
            parse_mysql_handshake(packet),
            "No banner available",
        )

    def test_missing_version_terminator(self):
        payload = b"\x0a8.0.36"
        packet = (
            len(payload).to_bytes(3, "little")
            + b"\x00"
            + payload
        )

        self.assertEqual(
            parse_mysql_handshake(packet),
            "No banner available",
        )

    def test_empty_version(self):
        payload = b"\x0a\x00"
        packet = (
            len(payload).to_bytes(3, "little")
            + b"\x00"
            + payload
        )

        self.assertEqual(
            parse_mysql_handshake(packet),
            "No banner available",
        )


class TestPostgreSQLProtocol(unittest.TestCase):

    def test_build_startup_message(self):
        message = build_postgresql_startup_message()

        declared_length = int.from_bytes(message[:4], "big")
        protocol_version = int.from_bytes(message[4:8], "big")

        self.assertEqual(declared_length, len(message))
        self.assertEqual(protocol_version, 196608)
        self.assertIn(b"user\x00aegis\x00", message)
        self.assertIn(b"database\x00postgres\x00", message)

    def test_valid_server_version(self):
        payload = b"server_version\x0016.2\x00\x00"
        message = (
            b"S"
            + (len(payload) + 4).to_bytes(4, "big")
            + payload
        )

        self.assertEqual(
            parse_postgresql_response(message),
            "PostgreSQL 16.2",
        )

    def test_recognized_message_without_version(self):
        message = b"Z\x00\x00\x00\x04"

        self.assertEqual(
            parse_postgresql_response(message),
            "PostgreSQL",
        )

    def test_empty_response(self):
        self.assertEqual(
            parse_postgresql_response(b""),
            "No banner available",
        )

    def test_incomplete_header(self):
        self.assertEqual(
            parse_postgresql_response(b"Z\x00"),
            "No banner available",
        )

    def test_invalid_message_length(self):
        message = b"Z\x00\x00\x00\x03"

        self.assertEqual(
            parse_postgresql_response(message),
            "No banner available",
        )

    def test_incomplete_message(self):
        message = b"Z\x00\x00\x00\x10"

        self.assertEqual(
            parse_postgresql_response(message),
            "No banner available",
        )

    def test_invalid_message_type(self):
        message = b"X\x00\x00\x00\x04"

        self.assertEqual(
            parse_postgresql_response(message),
            "No banner available",
        )


if __name__ == "__main__":
    unittest.main()
