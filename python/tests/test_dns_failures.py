from unittest.mock import MagicMock, patch

import dns.resolver
import pytest

from aegis.dns.enumeration import enumerate_dns
from aegis.dns.subdomain_enum import enumerate_subdomains
from aegis.main import main


def answer(value):
    return [MagicMock(to_text=lambda: value)]


@patch("aegis.dns.enumeration.dns.resolver.Resolver")
def test_enumerate_dns_reports_a_failed_lookup(resolver_mock):
    resolver_mock.return_value.resolve.side_effect = (
        dns.resolver.LifetimeTimeout
    )

    with pytest.raises(RuntimeError, match=r"DNS lookup for example\.com"):
        enumerate_dns("example.com")


@patch("aegis.dns.enumeration.dns.resolver.Resolver")
def test_enumerate_dns_keeps_partial_results(resolver_mock):
    def resolve(domain, record_type):
        if record_type == "A":
            return answer("192.0.2.1")

        raise dns.resolver.LifetimeTimeout

    resolver_mock.return_value.resolve.side_effect = resolve

    result = enumerate_dns("example.com")

    assert result["A"] == ["192.0.2.1"]
    assert result["MX"] == []


@patch("aegis.dns.subdomain_enum.dns.resolver.Resolver")
def test_subdomains_report_failed_lookups(resolver_mock):
    resolver_mock.return_value.resolve.side_effect = (
        dns.resolver.NoNameservers
    )

    with pytest.raises(RuntimeError, match="2 of 2 subdomain lookups failed"):
        enumerate_subdomains("example.com", wordlist=["www", "api"])


@patch("aegis.dns.subdomain_enum.dns.resolver.Resolver")
def test_subdomains_keep_partial_results(resolver_mock):
    def resolve(hostname, record_type):
        if hostname == "www.example.com" and record_type == "A":
            return answer("192.0.2.1")

        raise dns.resolver.LifetimeTimeout

    resolver_mock.return_value.resolve.side_effect = resolve

    result = enumerate_subdomains("example.com", wordlist=["www", "api"])

    assert [item["subdomain"] for item in result] == ["www.example.com"]


def test_subdomains_reject_too_many_workers():
    with pytest.raises(ValueError, match="between 1 and 200"):
        enumerate_subdomains("example.com", max_workers=201)


@pytest.mark.parametrize(
    ("command", "function"),
    [
        ("dns", "aegis.main.enumerate_dns"),
        ("subdomains", "aegis.main.enumerate_subdomains"),
    ],
)
def test_cli_exits_with_error_when_lookups_fail(
    command,
    function,
    monkeypatch,
    capsys,
):
    monkeypatch.setattr(
        "sys.argv",
        ["aegis", command, "--domain", "example.com"],
    )

    with (
        patch(function, side_effect=RuntimeError("Resolver unavailable")),
        pytest.raises(SystemExit) as error,
    ):
        main()

    assert error.value.code == 1
    assert "Resolver unavailable" in capsys.readouterr().err
