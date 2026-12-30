import http.client
import re
from urllib.parse import urlsplit


SECURITY_HEADERS = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)


def clean(value: str) -> str:
    """Remove control characters so a server cannot drive the terminal."""
    printable = (char if char.isprintable() else "?" for char in value)
    return "".join(printable).strip()


def check_header(name: str, headers, is_https: bool) -> tuple[str, str]:
    """Return (status, value) for one security header."""
    value = clean(headers.get(name, ""))

    # Browsers ignore HSTS received over plain HTTP.
    if name == "Strict-Transport-Security":
        if not is_https:
            return "N/A", value

        if value and not re.search(r'max-age\s*=\s*"?0*[1-9]', value, re.I):
            return "INVALID", value

    if name == "X-Content-Type-Options":
        if value and value.split(",")[0].strip().lower() != "nosniff":
            return "INVALID", value

    # CSP frame-ancestors replaces X-Frame-Options.
    if name == "X-Frame-Options" and not value:
        policy = headers.get("Content-Security-Policy", "").lower()

        if "frame-ancestors" in policy:
            return "PRESENT", "covered by CSP frame-ancestors"

    return ("PRESENT" if value else "MISSING"), value


def analyze_http(url: str, timeout: float = 5.0) -> list[dict]:
    """
    Send one GET request (redirects are not followed) and report its headers.

    Raises ValueError for invalid arguments and RuntimeError when the request
    fails, including TLS certificate errors.
    """
    parts = urlsplit(url)

    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("URL must look like http://host or https://host.")

    if parts.username or parts.password:
        raise ValueError("Credentials in the URL are not supported.")

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    port = parts.port  # Raises ValueError for an invalid port.
    is_https = parts.scheme == "https"
    connection_class = (
        http.client.HTTPSConnection if is_https
        else http.client.HTTPConnection
    )
    path = parts.path or "/"

    if parts.query:
        path += f"?{parts.query}"

    connection = connection_class(parts.hostname, port, timeout=timeout)

    try:
        connection.request("GET", path, headers={"User-Agent": "Aegis/0.2.0"})
        response = connection.getresponse()
        headers = response.headers

        def row(name, status, value):
            return {"header": name, "status": status, "value": value}

        results = [
            row("Status", "INFO", clean(f"{response.status} {response.reason}"))
        ]

        for name in ("Server", "Location"):
            if headers.get(name):
                results.append(row(name, "INFO", clean(headers[name])))

        for name in SECURITY_HEADERS:
            results.append(row(name, *check_header(name, headers, is_https)))

        return results

    except (OSError, http.client.HTTPException) as error:
        raise RuntimeError(f"HTTP request failed: {error}") from error

    finally:
        connection.close()
