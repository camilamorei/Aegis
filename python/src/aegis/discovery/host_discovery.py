import ipaddress
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed


IS_WINDOWS = sys.platform == "win32"


def ping_command(ip: str) -> list[str]:
    if IS_WINDOWS:
        # -n is the echo count and -w the timeout in milliseconds.
        return ["ping", "-n", "1", "-w", "1000", ip]

    return ["ping", "-n", "-c", "1", "-W", "1", ip]


def is_host_alive(ip: str) -> bool:
    try:
        result = subprocess.run(
            ping_command(str(ip)),
            capture_output=True,
            timeout=2,
            check=False
        )

        if result.returncode != 0:
            return False

        # Windows also exits with 0 for "Destination host unreachable".
        return not IS_WINDOWS or b"TTL=" in result.stdout.upper()

    except subprocess.TimeoutExpired:
        return False

    except FileNotFoundError as error:
        raise ValueError("The 'ping' command was not found.") from error

    except OSError as error:
        # A ping that cannot run says nothing about the host being offline.
        raise ValueError(f"Could not run the 'ping' command: {error}") from error


def discover_hosts(target: str) -> list[str]:
    try:
        if "/" in target:
            network = ipaddress.ip_network(target, strict=False)

            if not isinstance(network, ipaddress.IPv4Network):
                raise ValueError("Only IPv4 networks are supported.")

            if network.num_addresses > 256:
                raise ValueError("Network too large. Maximum: 256 addresses.")

            hosts = list(network.hosts())

        else:
            address = ipaddress.ip_address(target)

            if not isinstance(address, ipaddress.IPv4Address):
                raise ValueError("Only IPv4 addresses are supported.")

            hosts = [address]

    except ValueError as error:
        raise ValueError(f"Invalid target: {error}") from error

    active_hosts = []

    with ThreadPoolExecutor(max_workers=32) as executor:
        tasks = {
            executor.submit(is_host_alive, ip): ip
            for ip in hosts
        }

        for task in as_completed(tasks):
            ip = tasks[task]

            if task.result():
                active_hosts.append(str(ip))

    return sorted(active_hosts, key=ipaddress.ip_address)
