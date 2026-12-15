"""Target parsing: a single host, or a whole network in CIDR notation."""

from __future__ import annotations

import ipaddress

# Refuse networks bigger than a /20 (4094 hosts) so a typo such as /8 does not
# start a 16-million-host scan.
MAX_HOSTS = 4096


def expand_targets(spec: str) -> list[str]:
    """Expand a target spec into the list of hosts to scan.

    A spec without ``/`` is a single host (name or IP) and is returned as is.
    A spec with ``/`` is a network in CIDR notation and expands to its usable
    host addresses; host bits are allowed (``192.168.1.10/24`` means the
    ``192.168.1.0/24`` network).

    >>> expand_targets("example.com")
    ['example.com']
    >>> expand_targets("10.0.0.0/30")
    ['10.0.0.1', '10.0.0.2']
    """
    spec = spec.strip()
    if "/" not in spec:
        return [spec]

    try:
        network = ipaddress.ip_network(spec, strict=False)
    except ValueError as exc:
        raise ValueError(f"invalid network {spec!r}: {exc}") from None

    if network.num_addresses > MAX_HOSTS:
        raise ValueError(
            f"network {network} has {network.num_addresses} addresses; "
            f"the limit is {MAX_HOSTS} (a /20 for IPv4)"
        )

    hosts = [str(ip) for ip in network.hosts()]
    # /32 and /128 networks have no separate "hosts" on older Pythons.
    return hosts or [str(network.network_address)]
