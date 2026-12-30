import math
import socket

import pytest

from aegis.scanner import tcp_scanner


class FragmentedSocket:
    def __init__(self, chunks, timeout=1.0):
        self.chunks = list(chunks)
        self.timeout = timeout

    def gettimeout(self):
        return self.timeout

    def settimeout(self, value):
        self.timeout = value

    def recv(self, size):
        if self.chunks:
            return self.chunks.pop(0)
        raise socket.timeout


def test_receive_response_collects_fragmented_data_and_restores_timeout():
    sock = FragmentedSocket([b"first ", b"second"])

    result = tcp_scanner.receive_response(sock, timeout=1.0)

    assert result == b"first second"
    assert sock.timeout == 1.0


@pytest.mark.parametrize("timeout", [math.nan, math.inf, -math.inf, 0, -1, True, "1"])
def test_scan_ports_rejects_invalid_timeout(timeout):
    with pytest.raises(ValueError, match="finite number greater than zero"):
        tcp_scanner.scan_ports("127.0.0.1", 1, 1, timeout=timeout)


def test_scan_ports_keeps_going_when_one_port_inspection_raises(monkeypatch):
    def fail_inspection(*args, **kwargs):
        raise RuntimeError("simulated per-port failure")

    monkeypatch.setattr(tcp_scanner, "get_port_state", fail_inspection)

    result = tcp_scanner.scan_ports(
        "127.0.0.1",
        1,
        1,
        timeout=0.1,
        workers=1,
    )

    assert result == [
        {
            "port": 1,
            "state": "ERROR",
            "service": "UNKNOWN",
            "version": "Unknown",
            "banner": "No banner available",
        }
    ]
