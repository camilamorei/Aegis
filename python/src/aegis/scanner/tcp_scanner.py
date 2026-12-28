
import ipaddress
import socket
import ssl

from concurrent.futures import ThreadPoolExecutor, as_completed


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

                        except socket.timeout:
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

                response = sock.recv(4096)

                if not response:
                    return "No banner available"

                return parse_postgresql_response(response)

            # Redis: envia PING usando RESP.
            if port in REDIS_PORTS:
                sock.sendall(
                    b"*1\r\n$4\r\nPING\r\n"
                )

                response = sock.recv(4096)

                if not response:
                    return "No banner available"

                return response.decode(
                    "utf-8",
                    errors="replace"
                ).strip()

            # MySQL: o servidor envia o handshake primeiro.
            if port in MYSQL_PORTS:
                response = sock.recv(4096)

                if not response:
                    return "No banner available"

                return parse_mysql_handshake(response)

            # Outros serviços que enviam banner espontaneamente.
            if port not in HTTP_PORTS:
                try:
                    banner = sock.recv(4096)

                    if banner:
                        mysql_banner = parse_mysql_handshake(banner)

                        if mysql_banner != "No banner available":
                            return mysql_banner

                        return banner.decode(
                            "utf-8",
                            errors="replace"
                        ).strip()

                except socket.timeout:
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

                except socket.timeout:
                    break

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

    if response.startswith("+PONG") or response.startswith("-NOAUTH"):
        return "Redis"

    if response.startswith("MYSQL "):
        return "MySQL"

    if response.startswith("POSTGRESQL"):
        return "PostgreSQL"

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

    if service == "FTP" and banner:
        return banner.splitlines()[0].strip()

    if service == "MySQL" and banner.startswith("MySQL "):
        return banner[6:].strip() or "Unknown"

    if service == "PostgreSQL" and banner.startswith("PostgreSQL "):
        return banner[len("PostgreSQL "):].strip() or "Unknown"

    return "Unknown"


def check_port(
    target: str,
    port: int,
    timeout: float = 1.0
) -> bool:

    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as sock:

            sock.settimeout(timeout)

            return sock.connect_ex((target, port)) == 0

    except OSError:
        return False


def scan_ports(
    target: str,
    start_port: int,
    end_port: int,
    timeout: float = 1.0,
    workers: int = 100
) -> list[dict]:

    try:
        address = ipaddress.ip_address(target)

        if not isinstance(address, ipaddress.IPv4Address):
            raise ValueError("Only IPv4 addresses are supported.")

    except ValueError as error:
        raise ValueError(f"Invalid target: {error}") from error

    if not 1 <= start_port <= 65535:
        raise ValueError("Invalid start port.")

    if not 1 <= end_port <= 65535:
        raise ValueError("Invalid end port.")

    if start_port > end_port:
        raise ValueError("Start port cannot exceed end port.")

    if not 1 <= workers <= 200:
        raise ValueError("Workers must be between 1 and 200.")

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    open_ports = []

    with ThreadPoolExecutor(max_workers=workers) as executor:
        tasks = {
            executor.submit(
                check_port,
                target,
                port,
                timeout
            ): port

            for port in range(start_port, end_port + 1)
        }

        for task in as_completed(tasks):
            port = tasks[task]

            if task.result():
                banner = grab_banner(
                    target,
                    port,
                    timeout
                )

                service = identify_service(port, banner)
                version = extract_version(service, banner)

                first_line = (
                    banner.splitlines()[0]
                    if banner != "No banner available"
                    else banner
                )

                open_ports.append({
                    "port": port,
                    "state": "OPEN",
                    "service": service,
                    "version": version,
                    "banner": first_line[:150]
                })

    return sorted(
        open_ports,
        key=lambda item: item["port"]
    )

