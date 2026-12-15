"""porthawk — a fast asynchronous TCP connect scanner.

Author: ballesteross
License: MIT
"""

__version__ = "0.1.0"
__author__ = "ballesteross"

from .ports import TOP_PORTS, parse_ports
from .scanner import PortResult, probe_port, resolve_host, scan, scan_many, service_name
from .targets import expand_targets

__all__ = [
    "__version__",
    "parse_ports",
    "TOP_PORTS",
    "scan",
    "scan_many",
    "expand_targets",
    "probe_port",
    "resolve_host",
    "service_name",
    "PortResult",
]
