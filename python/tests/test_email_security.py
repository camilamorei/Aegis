from unittest.mock import MagicMock, patch

import dns.resolver
import pytest

from aegis.dns.email_security import (
    analyze_email_security,
    assess_dmarc,
    assess_spf,
)
from aegis.main import main


@pytest.mark.parametrize(
    ("records", "status"),
    [
        (["v=spf1 include:_spf.example.net -all"], "OK"),
        (["v=spf1 ~all"], "OK"),
        (["v=spf1 ?all"], "WEAK"),
        (["v=spf1 +all"], "WEAK"),
        (["v=spf1 all"], "WEAK"),
        (["v=spf1 mx"], "WEAK"),
        (["v=spf1 redirect=_spf.example.net"], "INFO"),
        (["v=spf1 -all", "v=spf1 ~all"], "INVALID"),
        (["v=spf10 -all", "google-site-verification=abc"], "MISSING"),
    ],
)
def test_assess_spf(records, status):
    assert assess_spf(records)[0] == status


@pytest.mark.parametrize(
    ("records", "status"),
    [
        (["v=DMARC1; p=reject"], "OK"),
        (["v=DMARC1;p=quarantine; rua=mailto:a@example.com"], "OK"),
        (["v=DMARC1; p=none"], "WEAK"),
        (["v=DMARC1; p=reject; pct=25"], "WEAK"),
        (["v=DMARC1; rua=mailto:a@example.com"], "INVALID"),
        (["v=DMARC1; p=reject", "v=DMARC1; p=none"], "INVALID"),
        (["v=DMARC10; p=reject"], "MISSING"),
        ([], "MISSING"),
    ],
)
def test_assess_dmarc(records, status):
    assert assess_dmarc(records)[0] == status


def txt(*strings):
    record = MagicMock()
    record.strings = [value.encode() for value in strings]
    return record


def answer_from(zone):
    def resolve(name, record_type):
        result = zone[name]

        if isinstance(result, type):
            raise result

        return result

    return resolve


@patch("aegis.dns.email_security.dns.resolver.Resolver")
def test_reads_both_records_and_joins_split_strings(resolver_mock):
    resolver_mock.return_value.resolve.side_effect = answer_from({
        "example.com": [txt("v=spf1 ", "-all")],
        "_dmarc.example.com": dns.resolver.NXDOMAIN,
    })

    spf, dmarc = analyze_email_security("Example.COM.")

    assert (spf["status"], spf["value"]) == ("OK", "v=spf1 -all")
    assert dmarc["status"] == "MISSING"


@pytest.mark.parametrize(
    ("zone", "message"),
    [
        ({"example.com": dns.resolver.NXDOMAIN}, "does not exist"),
        ({"example.com": dns.resolver.LifetimeTimeout}, "failed"),
        (
            {
                "example.com": [],
                "_dmarc.example.com": dns.resolver.NoNameservers,
            },
            "failed",
        ),
    ],
)
@patch("aegis.dns.email_security.dns.resolver.Resolver")
def test_failures_are_not_reported_as_missing(resolver_mock, zone, message):
    resolver_mock.return_value.resolve.side_effect = answer_from(zone)

    with pytest.raises(RuntimeError, match=message):
        analyze_email_security("example.com")


@pytest.mark.parametrize(
    "domain", ["", "https://example.com", "user@example.com", "a b.com"]
)
def test_rejects_things_that_are_not_domains(domain):
    with pytest.raises(ValueError):
        analyze_email_security(domain)


@patch(
    "aegis.main.analyze_email_security",
    return_value=[
        {
            "record": "SPF",
            "status": "OK",
            "value": "v=spf1 -all",
            "detail": "Other senders fail (-all).",
        }
    ],
)
def test_cli_prints_results(mock_analyze, monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv", ["aegis", "email", "--domain", "example.com"]
    )

    main()

    mock_analyze.assert_called_once_with("example.com")
    assert "v=spf1 -all" in capsys.readouterr().out
