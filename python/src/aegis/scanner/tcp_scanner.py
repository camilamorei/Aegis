import errno
import ipaddress
import math
import re
import socket
import ssl
import sys
from concurrent.futures import ThreadPoolExecutor

from cryptography import x509
from cryptography.x509.oid import NameOID

COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    6379: "Redis",
    11211: "Memcached",
    8000: "HTTP",
    8080: "HTTP",
    8081: "HTTP",
    8443: "HTTPS",
}

HTTP_PORTS = {80, 8000, 8080, 8081}
HTTPS_PORTS = {443, 8443}
REDIS_PORTS = {6379}
MYSQL_PORTS = {3306}
POSTGRESQL_PORTS = {5432}
MEMCACHED_PORTS = {11211}

# Windows sockets use their own codes; the numbers do not clash with errno.
REFUSED_ERRORS = {errno.ECONNREFUSED, 10061}  # WSAECONNREFUSED
NOT_CONNECTED_ERRORS = {errno.ENOTCONN, 10057}  # WSAENOTCONN

# connect_ex() reports an expired socket timeout as EAGAIN/EWOULDBLOCK.
TIMEOUT_ERRORS = {
    errno.ETIMEDOUT,
    errno.EAGAIN,
    errno.EWOULDBLOCK,
    10035,  # WSAEWOULDBLOCK
    10060,  # WSAETIMEDOUT
}

# Windows retries a refused connection for about two seconds before failing,
# so a shorter timeout would report closed ports as filtered.
DEFAULT_TIMEOUT = 3.0 if sys.platform == "win32" else 1.0


def parse_mysql_handshake(data: bytes) -> str:
    if len(data) < 6:
        return "No banner available"

    payload_length = int.from_bytes(data[:3], "little")

    if payload_length + 4 > len(data):
        return "No banner available"

    payload = data[4:4 + payload_length]

    if not payload or payload[0] != 10:
        return "No banner available"

    version_end = payload.find(b"\x00", 1)

    if version_end == -1:
        return "No banner available"

    version = payload[1:version_end].decode(
        "utf-8",
        errors="replace"
    )

    if not version:
        return "No banner available"

    return f"MySQL {version}"


def build_postgresql_startup_message() -> bytes:
    parameters = (
        b"user\x00aegis\x00"
        b"database\x00postgres\x00"
        b"application_name\x00aegis\x00"
        b"client_encoding\x00UTF8\x00"
        b"\x00"
    )

    protocol_version = (3).to_bytes(2, "big") + b"\x00\x00"
    payload = protocol_version + parameters

    length = len(payload) + 4

    return length.to_bytes(4, "big") + payload


def parse_postgresql_response(data: bytes) -> str:
    offset = 0
    recognized = False
    version = None

    valid_messages = {
        b"R", b"E", b"S", b"K", b"Z",
        b"N", b"A", b"1", b"2", b"3",
        b"C", b"T", b"D", b"I",
    }

    while offset < len(data):
        if len(data) - offset < 5:
            break

        message_type = data[offset:offset + 1]
        message_length = int.from_bytes(
            data[offset + 1:offset + 5],
            "big"
        )

        if message_length < 4:
            return "No banner available"

        end = offset + 1 + message_length

        if end > len(data):
            break

        if message_type not in valid_messages:
            return "No banner available"

        payload = data[offset + 5:end]
        recognized = True

        if message_type == b"S":
            fields = payload.split(b"\x00")

            if len(fields) >= 3 and fields[0] == b"server_version":
                version = fields[1].decode(
                    "utf-8",
                    errors="replace"
                )

        offset = end

    if version:
        return f"PostgreSQL {version}"

    if recognized:
        return "PostgreSQL"

    return "No banner available"


def receive_response(
    sock: socket.socket,
    timeout: float,
    max_bytes: int = 4096,
    quiet_timeout: float = 0.15,
    terminator: bytes | None = None
) -> bytes:
    """Read a bounded response, allowing briefly for fragmented TCP data."""
    response = bytearray()

    try:
        while len(response) < max_bytes:
            try:
                chunk = sock.recv(min(1024, max_bytes - len(response)))
            except TimeoutError:
                break

            if not chunk:
                break

            response.extend(chunk)

            if terminator and response.endswith(terminator):
                break

            if len(response) == len(chunk):
                sock.settimeout(min(timeout, quiet_timeout))

        return bytes(response)
    finally:
        sock.settimeout(timeout)


def send_probe(
    target: str,
    port: int,
    payload: bytes,
    timeout: float
) -> bytes:
    """Abre uma conexão nova, envia a sonda e lê uma resposta."""
    try:
        with socket.create_connection(
            (target, port),
            timeout=timeout
        ) as sock:
            sock.settimeout(timeout)
            sock.sendall(payload)
            return receive_response(sock, timeout)

    except OSError:
        return b""


def probe_unknown_service(
    target: str,
    port: int,
    timeout: float
) -> str | None:
    """Testa Redis, Memcached e PostgreSQL fora das portas padrão."""
    reply = send_probe(target, port, b"*1\r\n$4\r\nPING\r\n", timeout)

    if reply.startswith((b"+PONG", b"-NOAUTH")):
        return reply.decode("utf-8", errors="replace").strip()

    reply = send_probe(target, port, b"version\r\n", timeout)

    if reply.startswith(b"VERSION "):
        return reply.decode("utf-8", errors="replace").strip()

    reply = send_probe(
        target,
        port,
        build_postgresql_startup_message(),
        timeout
    )
    banner = parse_postgresql_response(reply)

    if banner != "No banner available":
        return banner

    return None


def get_tls_certificate(
    target: str,
    port: int,
    timeout: float = 2.0
) -> str:
    """Resume o certificado TLS, mesmo que ele não seja confiável."""
    def handshake(context):
        with socket.create_connection(
            (target, port),
            timeout=timeout
        ) as sock, context.wrap_socket(sock, server_hostname=target) as tls:
            return tls.getpeercert(binary_form=True)

    # Sem verificação: só para LER o certificado, nenhum dado é enviado.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        certificate = x509.load_der_x509_certificate(handshake(context))
    except (OSError, ValueError):
        return ""

    try:
        handshake(ssl.create_default_context())
        status = "trusted"
    except OSError:
        status = "untrusted"

    def common_name(name):
        values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return values[0].value if values else name.rfc4514_string()

    return (
        f"CN={common_name(certificate.subject)}; "
        f"issuer={common_name(certificate.issuer)}; "
        f"expires={certificate.not_valid_after_utc:%Y-%m-%d}; "
        f"{status}"
    )


def grab_banner(
    target: str,
    port: int,
    timeout: float = 2.0,
    use_tls: bool | None = None,
    use_postgresql: bool | None = None
) -> str:

    if use_tls is None:
        use_tls = port in HTTPS_PORTS

    if use_postgresql is None:
        use_postgresql = port in POSTGRESQL_PORTS

    try:
        with socket.create_connection(
            (target, port),
            timeout=timeout
        ) as sock:

            sock.settimeout(timeout)

            if use_tls:
                context = ssl.create_default_context()

                with context.wrap_socket(
                    sock,
                    server_hostname=target
                ) as tls_sock:

                    request = (
                        f"HEAD / HTTP/1.0\r\n"
                        f"Host: {target}\r\n"
                        f"Connection: close\r\n"
                        f"\r\n"
                    )

                    tls_sock.sendall(request.encode())

                    response = bytearray()

                    while len(response) < 4096:
                        try:
                            chunk = tls_sock.recv(1024)

                            if not chunk:
                                break

                            response.extend(chunk)

                        except TimeoutError:
                            break

                    if not response:
                        return "No banner available"

                    return response.decode(
                        "utf-8",
                        errors="replace"
                    ).strip()

            # PostgreSQL: envia StartupMessage.
            if use_postgresql:
                sock.sendall(
                    build_postgresql_startup_message()
                )

                response = receive_response(sock, timeout)

                if not response:
                    return "No banner available"

                return parse_postgresql_response(response)

            # Redis: envia PING usando RESP.
            if port in REDIS_PORTS:
                sock.sendall(
                    b"*1\r\n$4\r\nPING\r\n"
                )

                response = receive_response(sock, timeout, terminator=bytes((13, 10)))

                if not response:
                    return "No banner available"

                return response.decode(
                    "utf-8",
                    errors="replace"
                ).strip()

            # Memcached: responde ao comando version.
            if port in MEMCACHED_PORTS:
                sock.sendall(b"version\r\n")
                response = receive_response(sock, timeout)

                if not response:
                    return "No banner available"

                return response.decode(
                    "utf-8",
                    errors="replace"
                ).strip()

            # MySQL: o servidor envia o handshake primeiro.
            if port in MYSQL_PORTS:
                response = receive_response(sock, timeout)

                if not response:
                    return "No banner available"

                return parse_mysql_handshake(response)

            # Outros serviços que enviam banner espontaneamente.
            if port not in HTTP_PORTS:
                try:
                    banner = receive_response(sock, timeout)

                    if banner:
                        mysql_banner = parse_mysql_handshake(banner)

                        if mysql_banner != "No banner available":
                            return mysql_banner

                        return banner.decode(
                            "utf-8",
                            errors="replace"
                        ).strip()

                except TimeoutError:
                    pass

            # Sondagem HTTP.
            request = (
                f"HEAD / HTTP/1.0\r\n"
                f"Host: {target}\r\n"
                f"Connection: close\r\n"
                f"\r\n"
            )

            sock.sendall(request.encode())

            response = bytearray()

            while len(response) < 4096:
                try:
                    chunk = sock.recv(1024)

                    if not chunk:
                        break

                    response.extend(chunk)

                except TimeoutError:
                    break

            if port not in HTTP_PORTS and not response.startswith(b"HTTP/"):
                found = probe_unknown_service(target, port, timeout)

                if found:
                    return found

            if not response:
                return "No banner available"

            return response.decode(
                "utf-8",
                errors="replace"
            ).strip()

    except (OSError, ssl.SSLError):
        return "No banner available"


def identify_service(port: int, banner: str) -> str:
    response = banner.upper()

    if response.startswith("HTTP/"):
        if port in HTTPS_PORTS:
            return "HTTPS"
        return "HTTP"

    if response.startswith("SSH-"):
        return "SSH"

    if response.startswith(("+PONG", "-NOAUTH")):
        return "Redis"

    if response.startswith("MYSQL "):
        return "MySQL"

    if response.startswith("POSTGRESQL"):
        return "PostgreSQL"

    if response.startswith("VERSION "):
        return "Memcached"

    if response.startswith("220"):
        if "SMTP" in response:
            return "SMTP"
        if "FTP" in response:
            return "FTP"

    if response.startswith("+OK") and ("POP3" in response or "DOVECOT" in response):
        return "POP3"

    if response.startswith("* OK") and "IMAP" in response:
        return "IMAP"

    if port in HTTPS_PORTS:
        return "HTTPS"

    if port == 21:
        return "FTP"

    if port == 25:
        return "SMTP"

    return COMMON_SERVICES.get(port, "UNKNOWN")


def extract_version(service: str, banner: str) -> str:
    if banner == "No banner available":
        return "Unknown"

    if service in {"HTTP", "HTTPS"}:
        for line in banner.splitlines():
            if line.lower().startswith("server:"):
                return line.split(":", 1)[1].strip() or "Unknown"

    if service == "SSH" and banner.startswith("SSH-"):
        return banner.splitlines()[0].strip()

    first = banner.splitlines()[0].strip() if banner else ""

    if service == "Memcached" and first.startswith("VERSION "):
        return first[len("VERSION "):]

    patterns = {
        "SMTP": r"^220[ -]\S+ ESMTP (.+)",
        "POP3": r"^\+OK (.+)",
        "IMAP": r"^\* OK (?:\[[^\]]*\] )?(.+)",
    }

    if service in patterns:
        match = re.match(patterns[service], first)
        return match.group(1) if match else "Unknown"

    if service == "FTP" and banner:
        return banner.splitlines()[0].strip()

    if service == "MySQL" and banner.startswith("MySQL "):
        return banner[6:].strip() or "Unknown"

    if service == "PostgreSQL" and banner.startswith("PostgreSQL "):
        return banner[len("PostgreSQL "):].strip() or "Unknown"

    return "Unknown"


def classify_error(code: int | None) -> str:
    if code == 0:
        return "OPEN"

    if code in REFUSED_ERRORS:
        return "CLOSED"

    if code in TIMEOUT_ERRORS:
        return "FILTERED"

    return "ERROR"


def is_self_connection(sock: socket.socket) -> bool:
    """
    On loopback the kernel may pick the destination port as the source port,
    so the socket connects to itself and nothing is actually listening.
    """
    try:
        return sock.getsockname() == sock.getpeername()

    except OSError as error:
        # The peer already reset the connection: the port did accept it.
        if error.errno in NOT_CONNECTED_ERRORS:
            return False

        raise


def get_port_state(
    target: str,
    port: int,
    timeout: float = DEFAULT_TIMEOUT
) -> str:
    """Connect once and return OPEN, CLOSED, FILTERED or ERROR."""
    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as sock:

            sock.settimeout(timeout)

            state = classify_error(sock.connect_ex((target, port)))

            if state == "OPEN" and is_self_connection(sock):
                return "CLOSED"

            return state

    except TimeoutError:
        return "FILTERED"

    except OSError as error:
        return classify_error(error.errno)


def check_port(
    target: str,
    port: int,
    timeout: float = DEFAULT_TIMEOUT
) -> bool:

    return get_port_state(target, port, timeout) == "OPEN"


def scan_ports(
    target: str,
    start_port: int,
    end_port: int,
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = 100
) -> list[dict]:

    try:
        address = ipaddress.ip_address(target)

        if not isinstance(address, ipaddress.IPv4Address):
            raise ValueError(  # noqa: TRY004
                "Only IPv4 addresses are supported."
            )

    except ValueError as error:
        raise ValueError(f"Invalid target: {error}") from error

    if not 1 <= start_port <= 65535:
        raise ValueError("Invalid start port.")

    if not 1 <= end_port <= 65535:
        raise ValueError("Invalid end port.")

    if start_port > end_port:
        raise ValueError("Start port cannot exceed end port.")

    if (
        isinstance(workers, bool)
        or not isinstance(workers, int)
        or not 1 <= workers <= 200
    ):
        raise ValueError("Workers must be an integer between 1 and 200.")

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("Timeout must be a finite number greater than zero.")

    def inspect_port(port: int) -> dict:
        try:
            state = get_port_state(target, port, timeout)

            if state != "OPEN":
                return {
                    "port": port,
                    "state": state,
                    "service": "UNKNOWN",
                    "version": "Unknown",
                    "banner": "No banner available"
                }

            banner = grab_banner(target, port, timeout)
            service = identify_service(port, banner)

            first_line = (
                banner.splitlines()[0]
                if banner != "No banner available"
                else banner
            )

            result = {
                "port": port,
                "state": "OPEN",
                "service": service,
                "version": extract_version(service, banner),
                "banner": first_line[:150]
            }

            if port in HTTPS_PORTS:
                certificate = get_tls_certificate(target, port, timeout)

                if certificate:
                    result["certificate"] = certificate

            return result

        # Keep individual port failures isolated from the rest of the scan.
        except Exception:  # noqa: BLE001
            return {
                "port": port,
                "state": "ERROR",
                "service": "UNKNOWN",
                "version": "Unknown",
                "banner": "No banner available"
            }

    with ThreadPoolExecutor(max_workers=workers) as executor:
        ports = range(start_port, end_port + 1)
        results = list(executor.map(inspect_port, ports))

    # Mantém as mesmas colunas em todas as linhas do relatório.
    if any("certificate" in item for item in results):
        for item in results:
            item.setdefault("certificate", "")

    return results
