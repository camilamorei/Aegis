import socket
import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID

from aegis.services.http_headers import clean


def create_trusted_context() -> ssl.SSLContext:
    return ssl.create_default_context()


def create_inspection_context() -> ssl.SSLContext:
    """No verification: only used to READ a certificate that failed it."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def handshake(context, target: str, port: int, timeout: float):
    """Return (protocol version, cipher name, DER certificate)."""
    with socket.create_connection((target, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=target) as tls:
            return (
                tls.version(),
                tls.cipher()[0],
                tls.getpeercert(binary_form=True),
            )


def common_name(name: x509.Name) -> str:
    values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(values[0].value) if values else name.rfc4514_string()


def alternative_names(certificate: x509.Certificate) -> list[str]:
    try:
        extension = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
    except x509.ExtensionNotFound:
        return []

    return [str(entry.value) for entry in extension.value]


def analyze_tls(
    target: str,
    port: int = 443,
    timeout: float = 5.0
) -> list[dict]:
    """
    Report the negotiated TLS session and the server certificate.

    Raises ValueError for invalid arguments and RuntimeError when no TLS
    session can be established.
    """
    if not target or not target.strip():
        raise ValueError("Target cannot be empty.")

    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    trusted = "yes"

    try:
        try:
            session = handshake(
                create_trusted_context(), target, port, timeout
            )
        except ssl.SSLCertVerificationError as error:
            trusted = f"no ({error.verify_message})"
            session = handshake(
                create_inspection_context(), target, port, timeout
            )

        version, cipher, der = session
        certificate = x509.load_der_x509_certificate(der)
        expires = certificate.not_valid_after_utc
        days_left = (expires - datetime.now(timezone.utc)).days

        fields = [
            ("Protocol", version),
            ("Cipher", cipher),
            ("Trusted", trusted),
            ("Subject", common_name(certificate.subject)),
            ("Issuer", common_name(certificate.issuer)),
            ("Names", ", ".join(alternative_names(certificate)) or "None"),
            ("Valid from", f"{certificate.not_valid_before_utc:%Y-%m-%d}"),
            ("Expires", f"{expires:%Y-%m-%d}"),
            ("Days left", str(days_left)),
        ]

    except (OSError, ValueError) as error:
        raise RuntimeError(f"TLS analysis failed: {error}") from error

    return [
        {"field": field, "value": clean(value)}
        for field, value in fields
    ]
