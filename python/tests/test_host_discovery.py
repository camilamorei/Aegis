import subprocess
from types import SimpleNamespace

import pytest

from aegis.discovery import host_discovery


class TestIsHostAlive:
    def test_returns_true_when_ping_succeeds(self, monkeypatch):
        def mock_run(*args, **kwargs):
            return SimpleNamespace(returncode=0, stdout=b"TTL=64")

        monkeypatch.setattr(
            host_discovery.subprocess,
            "run",
            mock_run
        )

        assert host_discovery.is_host_alive("192.0.2.1") is True

    def test_returns_false_when_ping_fails(self, monkeypatch):
        def mock_run(*args, **kwargs):
            return SimpleNamespace(returncode=1)

        monkeypatch.setattr(
            host_discovery.subprocess,
            "run",
            mock_run
        )

        assert host_discovery.is_host_alive("192.0.2.1") is False

    def test_returns_false_when_ping_times_out(self, monkeypatch):
        def mock_run(*args, **kwargs):
            raise subprocess.TimeoutExpired(cmd="ping", timeout=2)

        monkeypatch.setattr(
            host_discovery.subprocess,
            "run",
            mock_run
        )

        assert host_discovery.is_host_alive("192.0.2.1") is False


def test_missing_ping_gives_a_clear_error(monkeypatch):
    def mock_run(*args, **kwargs):
        raise FileNotFoundError("ping")

    monkeypatch.setattr(host_discovery.subprocess, "run", mock_run)

    with pytest.raises(ValueError, match="'ping' command was not found"):
        host_discovery.discover_hosts("192.0.2.1")


def test_ping_that_cannot_run_gives_a_clear_error(monkeypatch):
    def mock_run(*args, **kwargs):
        raise PermissionError("Permission denied")

    monkeypatch.setattr(host_discovery.subprocess, "run", mock_run)

    with pytest.raises(
        ValueError,
        match="Could not run the 'ping' command: Permission denied",
    ):
        host_discovery.discover_hosts("192.0.2.1")


class TestWindowsPing:
    def test_uses_windows_options(self, monkeypatch):
        monkeypatch.setattr(host_discovery, "IS_WINDOWS", True)

        assert host_discovery.ping_command("192.0.2.1") == [
            "ping", "-n", "1", "-w", "1000", "192.0.2.1"
        ]

    @pytest.mark.parametrize(
        ("output", "alive"),
        [
            (b"Reply from 192.0.2.1: bytes=32 time=1ms TTL=64", True),
            (b"Reply from 192.0.2.9: Destination host unreachable.", False),
        ],
    )
    def test_requires_a_real_reply(self, monkeypatch, output, alive):
        monkeypatch.setattr(host_discovery, "IS_WINDOWS", True)
        monkeypatch.setattr(
            host_discovery.subprocess,
            "run",
            lambda *args, **kwargs: SimpleNamespace(
                returncode=0, stdout=output
            ),
        )

        assert host_discovery.is_host_alive("192.0.2.1") is alive


class TestDiscoverHosts:
    def test_discovers_single_ipv4_address(self, monkeypatch):
        monkeypatch.setattr(
            host_discovery,
            "is_host_alive",
            lambda ip: True
        )

        result = host_discovery.discover_hosts("192.0.2.10")

        assert result == ["192.0.2.10"]

    def test_returns_empty_list_when_no_hosts_are_alive(self, monkeypatch):
        monkeypatch.setattr(
            host_discovery,
            "is_host_alive",
            lambda ip: False
        )

        result = host_discovery.discover_hosts("192.0.2.0/29")

        assert result == []

    def test_discovers_and_sorts_network_hosts(self, monkeypatch):
        active_ips = {"192.0.2.2", "192.0.2.10"}

        monkeypatch.setattr(
            host_discovery,
            "is_host_alive",
            lambda ip: str(ip) in active_ips
        )

        result = host_discovery.discover_hosts("192.0.2.0/28")

        assert result == ["192.0.2.2", "192.0.2.10"]

    def test_accepts_network_with_256_addresses(self, monkeypatch):
        monkeypatch.setattr(
            host_discovery,
            "is_host_alive",
            lambda ip: False
        )

        result = host_discovery.discover_hosts("192.0.2.0/24")

        assert result == []

    def test_rejects_network_larger_than_256_addresses(self):
        with pytest.raises(ValueError, match="Network too large"):
            host_discovery.discover_hosts("192.0.2.0/23")

    def test_rejects_invalid_target(self):
        with pytest.raises(ValueError, match="Invalid target"):
            host_discovery.discover_hosts("invalid-target")

    def test_rejects_ipv6_address(self):
        with pytest.raises(ValueError, match="Only IPv4 addresses"):
            host_discovery.discover_hosts("2001:db8::1")

    def test_rejects_ipv6_network(self):
        with pytest.raises(ValueError, match="Only IPv4 networks"):
            host_discovery.discover_hosts("2001:db8::/120")
