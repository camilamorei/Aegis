import ipaddress
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from aegis.main import main
from aegis.services.tls_analyzer import analyze_tls


NOW = datetime.now(timezone.utc)


def name(text):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def key_usage(is_ca):
    return x509.KeyUsage(
        digital_signature=not is_ca, key_cert_sign=is_ca, crl_sign=is_ca,
        content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False,
        encipher_only=False, decipher_only=False,
    )


def build(subject, key, issuer_key, is_ca, expires, address=None):
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(name("Aegis Test CA"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=30))
        .not_valid_after(expires)
        .add_extension(x509.BasicConstraints(is_ca, None), critical=True)
        .add_extension(key_usage(is_ca), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                issuer_key.public_key()
            ),
            critical=False,
        )
    )

    if address:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address(address))]
            ),
            critical=False,
        ).add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )

    return builder.sign(issuer_key, hashes.SHA256())


@pytest.fixture
def tls_server(tmp_path):
    """Start a TLS server; return a factory giving (port, CA file)."""
    servers = []

    def start(days=90, address="127.0.0.1"):
        ca_key = ec.generate_private_key(ec.SECP256R1())
        key = ec.generate_private_key(ec.SECP256R1())
        ca = build(
            "Aegis Test CA", ca_key, ca_key, True, NOW + timedelta(days=365)
        )
        leaf = build(
            "aegis.test", key, ca_key, False,
            NOW + timedelta(days=days, hours=1), address,
        )

        ca_file = tmp_path / "ca.pem"
        ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        chain = tmp_path / "leaf.pem"
        chain.write_bytes(
            leaf.public_bytes(serialization.Encoding.PEM)
            + key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(chain)
        server = socket.create_server(("127.0.0.1", 0))
        servers.append(server)

        def serve():
            while True:
                try:
                    client, _address = server.accept()
                except OSError:
                    return

                try:
                    with context.wrap_socket(client, server_side=True) as tls:
                        tls.recv(1)
                except OSError:
                    client.close()

        threading.Thread(target=serve, daemon=True).start()

        return server.getsockname()[1], ca_file

    yield start

    for server in servers:
        server.close()


def analyze(port, ca_file=None):
    context = ssl.create_default_context(cafile=ca_file)
    # The default since Python 3.13; test against it on every version.
    context.verify_flags |= ssl.VERIFY_X509_STRICT

    with patch(
        "aegis.services.tls_analyzer.create_trusted_context",
        return_value=context,
    ):
        rows = analyze_tls("127.0.0.1", port)

    return {row["field"]: row["value"] for row in rows}


def test_trusted_certificate(tls_server):
    result = analyze(*tls_server())

    assert result["Trusted"] == "yes"
    assert result["Protocol"].startswith("TLSv1.")
    assert result["Subject"] == "aegis.test"
    assert result["Issuer"] == "Aegis Test CA"
    assert result["Names"] == "127.0.0.1"
    assert result["Days left"] == "90"


@pytest.mark.parametrize(
    ("options", "reason"),
    [
        ({"days": -10}, "expired"),
        ({"address": "192.0.2.1"}, "mismatch"),
    ],
)
def test_bad_certificate_is_still_described(tls_server, options, reason):
    result = analyze(*tls_server(**options))

    assert result["Trusted"].startswith("no (")
    assert reason in result["Trusted"].lower()
    assert result["Subject"] == "aegis.test"


def test_unknown_authority(tls_server):
    port, _ca_file = tls_server()

    assert analyze(port)["Trusted"].startswith("no (")


def test_non_tls_service_is_an_error():
    server = socket.create_server(("127.0.0.1", 0))

    def reply_in_plain_text():
        client, _address = server.accept()
        with client:
            client.recv(4096)
            client.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")

    thread = threading.Thread(target=reply_in_plain_text, daemon=True)
    thread.start()

    with server:
        with pytest.raises(RuntimeError, match="TLS analysis failed"):
            analyze_tls("127.0.0.1", server.getsockname()[1])

        thread.join(timeout=5)


@pytest.mark.parametrize(
    "arguments", [("",), ("127.0.0.1", 0), ("127.0.0.1", 443, 0)]
)
def test_invalid_arguments(arguments):
    with pytest.raises(ValueError):
        analyze_tls(*arguments)


@patch(
    "aegis.main.analyze_tls",
    return_value=[{"field": "Protocol", "value": "TLSv1.3"}],
)
def test_cli_passes_target_and_port(mock_analyze, monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv",
        ["aegis", "tls", "--target", "example.com", "--port", "8443"],
    )

    main()

    mock_analyze.assert_called_once_with("example.com", 8443)
    assert "TLSv1.3" in capsys.readouterr().out
