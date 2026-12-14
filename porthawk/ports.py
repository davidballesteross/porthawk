"""Port-specification parsing and a small list of common ports."""

from __future__ import annotations

# A compact "top ports" list for quick scans (`-p top`).
TOP_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445,
    465, 587, 631, 993, 995, 1433, 1521, 1723, 2049, 2375, 3000, 3306,
    3389, 5000, 5432, 5672, 5900, 6379, 8000, 8008, 8080, 8443, 8888,
    9000, 9200, 11211, 27017,
)

MIN_PORT = 1
MAX_PORT = 65535


def parse_ports(spec: str) -> list[int]:
    """Parse a port specification into a sorted list of unique ports.

    Accepts comma-separated items, each either a single port (``80``) or an
    inclusive range (``1-1024``). The special values ``top`` and ``all`` are
    also recognised.

    >>> parse_ports("22,80,443")
    [22, 80, 443]
    >>> parse_ports("1-5,9")
    [1, 2, 3, 4, 5, 9]
    """
    spec = spec.strip().lower()
    if spec == "top":
        return sorted(TOP_PORTS)
    if spec == "all":
        return list(range(MIN_PORT, MAX_PORT + 1))

    ports: set[int] = set()
    for raw in spec.split(","):
        item = raw.strip()
        if not item:
            continue
        if "-" in item:
            lo_s, hi_s = item.split("-", 1)
            lo, hi = _port(lo_s), _port(hi_s)
            if lo > hi:
                raise ValueError(f"range start {lo} is greater than end {hi}")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(_port(item))
    if not ports:
        raise ValueError("no ports specified")
    return sorted(ports)


def _port(value: str) -> int:
    try:
        n = int(value)
    except ValueError as exc:
        raise ValueError(f"'{value}' is not a valid port number") from exc
    if not (MIN_PORT <= n <= MAX_PORT):
        raise ValueError(f"port {n} out of range ({MIN_PORT}-{MAX_PORT})")
    return n
