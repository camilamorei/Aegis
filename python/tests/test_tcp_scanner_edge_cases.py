import socket
import sys
from unittest.mock import MagicMock, patch

import pytest

from aegis.main import main, parse_ports
from aegis.scanner.tcp_scanner import (
    extract_version,
    grab_banner,
    identify_service,
    scan_ports,
)


@patch("aegis.scanner.tcp_scanner.ssl.create_default_context")
@patch("aegis.scanner.tcp_scanner.socket.create_connection")
def test_tls_timeout_returns_no_banner(mock_connection, mock_context):
    sock = MagicMock()
    sock.__enter__.return_value = sock
    mock_connection.return_value = sock

    tls_sock = MagicMock()
    tls_sock.__enter__.return_value = tls_sock
    tls_sock.recv.side_effect = socket.timeout

    context = MagicMock()
    context.wrap_socket.return_value = tls_sock
    mock_context.return_value = context

    result = grab_banner("127.0.0.1", 443)

    assert result == "No banner available"


@patch("aegis.scanner.tcp_scanner.socket.create_connection")
def test_http_timeout_returns_no_banner(mock_connection):
    sock = MagicMock()
    sock.__enter__.return_value = sock
    sock.recv.side_effect = socket.timeout
    mock_connection.return_value = sock

    result = grab_banner("127.0.0.1", 80)

    assert result == "No banner available"


@patch("aegis.scanner.tcp_scanner.parse_mysql_handshake")
@patch("aegis.scanner.tcp_scanner.socket.create_connection")
def test_grab_banner_returns_recognized_mysql_banner(
    mock_connection,
    mock_parser,
):
    sock = MagicMock()
    sock.__enter__.return_value = sock
    sock.recv.return_value = b"mysql handshake"
    mock_connection.return_value = sock

    mock_parser.return_value = "MySQL 8.0.36"

    result = grab_banner("127.0.0.1", 3307)

    assert result == "MySQL 8.0.36"


@patch("aegis.scanner.tcp_scanner.grab_banner", return_value="")
@patch("aegis.scanner.tcp_scanner.get_port_state", return_value="OPEN")
def test_scan_ports_keeps_port_open_when_banner_is_empty(
    mock_state,
    mock_banner,
):
    results = scan_ports("127.0.0.1", 9000, 9000)

    assert results == [
        {
            "port": 9000,
            "state": "OPEN",
            "service": "UNKNOWN",
            "version": "Unknown",
            "banner": "No banner available",
        }
    ]


@pytest.mark.parametrize(
    ("port", "banner", "expected"),
    [
        (443, "HTTP/1.1 200 OK", "HTTPS"),
        (6379, "+PONG", "Redis"),
        (3306, "MySQL 8.0.36", "MySQL"),
        (5432, "PostgreSQL 16.0", "PostgreSQL"),
        (8443, "unknown response", "HTTPS"),
        (21, "unknown response", "FTP"),
        (25, "unknown response", "SMTP"),
    ],
)
def test_identify_service_additional_protocols(port, banner, expected):
    assert identify_service(port, banner) == expected


@pytest.mark.parametrize(
    ("service", "banner", "expected"),
    [
        ("FTP", "220 Welcome to FTP", "220 Welcome to FTP"),
        ("MySQL", "MySQL 8.0.36", "8.0.36"),
        ("PostgreSQL", "PostgreSQL 16.0", "16.0"),
    ],
)
def test_extract_version_additional_protocols(service, banner, expected):
    assert extract_version(service, banner) == expected


def test_scan_ports_rejects_ipv6():
    with pytest.raises(ValueError, match="Only IPv4 addresses are supported"):
        scan_ports("::1", 1, 80)


def run_scan_cli(mock_scan, monkeypatch, capsys, states, *extra):
    mock_scan.return_value = [
        {
            "port": port,
            "state": state,
            "service": "UNKNOWN",
            "version": "Unknown",
            "banner": "No banner available",
        }
        for port, state in enumerate(states, start=1)
    ]
    monkeypatch.setattr(
        sys,
        "argv",
        ["aegis", "scan", "--target", "127.0.0.1", "--ports", "1-5", *extra],
    )

    main()

    return capsys.readouterr().out


MIXED_STATES = ["OPEN", "CLOSED", "CLOSED", "FILTERED", "ERROR"]


@patch("aegis.main.scan_ports")
def test_cli_summary_counts_each_state(mock_scan, monkeypatch, capsys):
    output = run_scan_cli(mock_scan, monkeypatch, capsys, MIXED_STATES)

    assert "1 open, 2 closed, 1 filtered, 1 error(s)." in output


@patch("aegis.main.scan_ports")
def test_cli_hides_closed_and_filtered_rows(mock_scan, monkeypatch, capsys):
    output = run_scan_cli(mock_scan, monkeypatch, capsys, MIXED_STATES)

    assert "1/tcp" in output
    assert "5/tcp" in output
    assert "2/tcp" not in output
    assert "3/tcp" not in output
    assert "4/tcp" not in output
    assert "Use --all" in output


@patch("aegis.main.scan_ports")
def test_cli_all_shows_only_open_and_filtered_rows(
    mock_scan, monkeypatch, capsys
):
    output = run_scan_cli(
        mock_scan, monkeypatch, capsys, MIXED_STATES, "--all"
    )

    assert "1/tcp" in output
    assert "4/tcp" in output

    assert "2/tcp" not in output
    assert "3/tcp" not in output
    assert "5/tcp" not in output

    assert "1 open, 2 closed, 1 filtered, 1 error(s)." in output
    assert "Use --all" not in output


@patch("aegis.main.scan_ports")
def test_cli_lists_a_single_closed_port(mock_scan, monkeypatch, capsys):
    output = run_scan_cli(mock_scan, monkeypatch, capsys, ["CLOSED"])

    assert "1/tcp" in output
    assert "Use --all" not in output


@patch("aegis.main.export_json")
@patch("aegis.main.scan_ports")
def test_cli_exports_hidden_rows(
    mock_scan, mock_export, monkeypatch, capsys
):
    run_scan_cli(
        mock_scan, monkeypatch, capsys, MIXED_STATES, "--output", "out.json"
    )

    assert len(mock_export.call_args.kwargs["results"]) == 5


@patch("aegis.main.export_json")
@patch("aegis.main.scan_ports")
def test_cli_all_exports_only_open_and_filtered_rows(
    mock_scan, mock_export, monkeypatch, capsys
):
    run_scan_cli(
        mock_scan,
        monkeypatch,
        capsys,
        MIXED_STATES,
        "--all",
        "--output",
        "out.json",
    )

    exported_results = mock_export.call_args.kwargs["results"]

    assert [result["port"] for result in exported_results] == [1, 4]
    assert [result["state"] for result in exported_results] == [
        "OPEN",
        "FILTERED",
    ]


@patch("aegis.main.export_html")
@patch("aegis.main.scan_ports")
def test_cli_all_exports_only_open_and_filtered_rows_to_html(
    mock_scan, mock_export, monkeypatch, capsys
):
    run_scan_cli(
        mock_scan,
        monkeypatch,
        capsys,
        MIXED_STATES,
        "--all",
        "--html",
        "out.html",
    )

    exported_results = mock_export.call_args.kwargs["results"]

    assert [result["port"] for result in exported_results] == [1, 4]
    assert [result["state"] for result in exported_results] == [
        "OPEN",
        "FILTERED",
    ]


@pytest.mark.parametrize(
    ("value", "expected"),
    [("22", (22, 22)), ("1-1000", (1, 1000)), ("80-80", (80, 80))],
)
def test_parse_ports(value, expected):
    assert parse_ports(value) == expected


@pytest.mark.parametrize("value", ["", "abc", "1-", "-5", "1-2-3", "22,80"])
def test_parse_ports_rejects_bad_format(value):
    with pytest.raises(ValueError, match="Use PORT or START-END"):
        parse_ports(value)
