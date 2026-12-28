import ipaddress
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed


def is_host_alive(ip: str) -> bool:
    try:
        result = subprocess.run(
            ["ping", "-n", "-c", "1", "-W", "1", str(ip)],
            capture_output=True,
            timeout=2,
            check=False
        )

        return result.returncode == 0

    except subprocess.TimeoutExpired:
        return False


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
