import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aegis.main import main
from aegis.services.http_headers import analyze_http, check_header


class Handler(BaseHTTPRequestHandler):

    server_version = "AegisHeaders/1.0"
    sys_version = ""

    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "http://192.0.2.1/elsewhere")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer\x1b[2J")
        self.send_header(
            "Content-Security-Policy", "frame-ancestors 'none'"
        )
        self.end_headers()

    def log_message(self, format, *args):
        pass


@pytest.fixture
def url():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    yield f"http://127.0.0.1:{server.server_address[1]}"

    server.shutdown()
    server.server_close()
    thread.join()


def test_reports_headers_without_following_redirects(url):
    results = {row["header"]: row for row in analyze_http(url)}

    assert results["Status"]["value"].startswith("302")
    assert results["Server"]["value"] == "AegisHeaders/1.0"
    assert results["Location"]["value"] == "http://192.0.2.1/elsewhere"
    assert results["X-Content-Type-Options"]["status"] == "PRESENT"
    assert results["X-Frame-Options"]["status"] == "PRESENT"
    assert results["Permissions-Policy"]["status"] == "MISSING"
    assert results["Strict-Transport-Security"]["status"] == "N/A"
    assert results["Referrer-Policy"]["value"] == "no-referrer?[2J"


@pytest.mark.parametrize(
    ("name", "value", "status"),
    [
        ("Strict-Transport-Security", "max-age=31536000", "PRESENT"),
        ("Strict-Transport-Security", "max-age=0", "INVALID"),
        ("Strict-Transport-Security", "includeSubDomains", "INVALID"),
        ("Strict-Transport-Security", "", "MISSING"),
        ("X-Content-Type-Options", "sniff", "INVALID"),
        ("X-Frame-Options", "", "MISSING"),
    ],
)
def test_check_header_over_https(name, value, status):
    assert check_header(name, {name: value}, True)[0] == status


@pytest.mark.parametrize(
    "bad_url",
    [
        "example.com",
        "ftp://example.com",
        "http://",
        "http://user:secret@127.0.0.1",
        "http://127.0.0.1:99999",
    ],
)
def test_rejects_invalid_urls(bad_url):
    with pytest.raises(ValueError):
        analyze_http(bad_url)


def test_refused_connection_is_an_error():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

        # Bound but not listening, so the connection is refused.
        with pytest.raises(RuntimeError, match="HTTP request failed"):
            analyze_http(f"http://127.0.0.1:{port}")


def test_cli_prints_and_exports(url, monkeypatch, capsys, tmp_path):
    output = tmp_path / "http.json"
    monkeypatch.setattr(
        "sys.argv",
        ["aegis", "http", "--url", url, "--output", str(output)],
    )

    main()

    assert "Permissions-Policy" in capsys.readouterr().out
    assert json.loads(output.read_text())["module"] == "http"
