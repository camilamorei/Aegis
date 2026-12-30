import json
from unittest.mock import MagicMock, patch

import dns.resolver
import pytest

from aegis.dns.reverse import reverse_lookup
from aegis.main import main


def ptr(name):
    record = MagicMock()
    record.to_text.return_value = name
    return record


@patch("aegis.dns.reverse.dns.resolver.Resolver")
def test_returns_sorted_names_without_trailing_dot(resolver_mock):
    resolver = resolver_mock.return_value
    resolver.resolve_address.return_value = [
        ptr("b.example.com."),
        ptr("a.example.com."),
    ]

    assert reverse_lookup("192.0.2.1") == ["a.example.com", "b.example.com"]
    resolver.resolve_address.assert_called_once_with("192.0.2.1")


@pytest.mark.parametrize(
    "error", [dns.resolver.NXDOMAIN, dns.resolver.NoAnswer]
)
@patch("aegis.dns.reverse.dns.resolver.Resolver")
def test_missing_record_is_an_empty_result(resolver_mock, error):
    resolver_mock.return_value.resolve_address.side_effect = error

    assert reverse_lookup("192.0.2.1") == []


@pytest.mark.parametrize(
    "error",
    [dns.resolver.LifetimeTimeout, dns.resolver.NoNameservers, OSError],
)
@patch("aegis.dns.reverse.dns.resolver.Resolver")
def test_failed_lookup_is_an_error(resolver_mock, error):
    resolver_mock.return_value.resolve_address.side_effect = error

    with pytest.raises(RuntimeError, match="Reverse lookup failed"):
        reverse_lookup("192.0.2.1")


@pytest.mark.parametrize(
    ("address", "timeout"), [("example.com", 2.0), ("192.0.2.1", 0)]
)
def test_invalid_arguments(address, timeout):
    with pytest.raises(ValueError):
        reverse_lookup(address, timeout)


@patch("aegis.main.reverse_lookup", return_value=["host.example.com"])
def test_cli_prints_and_exports(mock_lookup, monkeypatch, capsys, tmp_path):
    output = tmp_path / "reverse.json"
    monkeypatch.setattr(
        "sys.argv",
        ["aegis", "reverse", "--target", "192.0.2.1", "--output", str(output)],
    )

    main()

    assert "host.example.com" in capsys.readouterr().out
    assert json.loads(output.read_text())["results"] == [
        {"ip": "192.0.2.1", "hostname": "host.example.com"}
    ]


@patch("aegis.main.reverse_lookup", side_effect=RuntimeError("boom"))
def test_cli_exits_with_1_when_the_lookup_fails(
    mock_lookup, monkeypatch, capsys
):
    monkeypatch.setattr(
        "sys.argv", ["aegis", "reverse", "--target", "192.0.2.1"]
    )

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 1
    assert "boom" in capsys.readouterr().err
