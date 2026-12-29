import socket
import threading
import unittest

from unittest.mock import patch

from aegis.scanner.tcp_scanner import (
    extract_version,
    identify_service,
    probe_unknown_service,
    scan_ports,
)


class TestContentDetection(unittest.TestCase):

    def test_services_on_other_ports(self):
        cases = [
            ("220 mail ESMTP Postfix", "SMTP", "Postfix"),
            ("+OK Dovecot ready.", "POP3", "Dovecot ready."),
            ("* OK [CAPABILITY IMAP4rev1] Dovecot ready.", "IMAP", "Dovecot ready."),
            ("VERSION 1.6.21", "Memcached", "1.6.21"),
        ]

        for banner, service, version in cases:
            with self.subTest(banner=banner):
                self.assertEqual(identify_service(2525, banner), service)
                self.assertEqual(extract_version(service, banner), version)

    def test_redis_outside_default_port(self):
        with patch(
            "aegis.scanner.tcp_scanner.send_probe",
            return_value=b"+PONG\r\n",
        ):
            self.assertEqual(
                probe_unknown_service("127.0.0.1", 6380, 1.0),
                "+PONG",
            )

    def test_banners_are_collected_in_parallel(self):
        barrier = threading.Barrier(3, timeout=5)

        def slow_banner(*args, **kwargs):
            barrier.wait()
            return "No banner available"

        with patch(
            "aegis.scanner.tcp_scanner.get_port_state",
            return_value="OPEN",
        ):
            with patch("aegis.scanner.tcp_scanner.grab_banner", slow_banner):
                results = scan_ports("127.0.0.1", 9000, 9002)

        self.assertEqual([r["port"] for r in results], [9000, 9001, 9002])
        self.assertEqual([r["state"] for r in results], ["OPEN"] * 3)


class TestCertificate(unittest.TestCase):

    def test_self_signed_certificate_is_read(self):
        import ssl
        from pathlib import Path
        from aegis.scanner.tcp_scanner import get_tls_certificate

        certs = Path(__file__).parent / "certs"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certs / "cert.pem", certs / "key.pem")

        server = socket.create_server(("127.0.0.1", 0))

        def serve():
            for _ in range(2):
                client, _address = server.accept()
                try:
                    context.wrap_socket(client, server_side=True).close()
                except OSError:
                    client.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

        try:
            summary = get_tls_certificate(
                "127.0.0.1", server.getsockname()[1]
            )
        finally:
            thread.join(timeout=5)
            server.close()

        self.assertIn("expires=", summary)
        self.assertTrue(summary.endswith("untrusted"))


if __name__ == "__main__":
    unittest.main()
