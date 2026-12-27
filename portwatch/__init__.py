"""portwatch: Zero-dependency cross-platform local port & process inspector."""

from .scanner import (
    PortEntry,
    filter_entries,
    kill_pid,
    parse_linux_ss,
    parse_macos_lsof,
    parse_windows_netstat,
    scan_ports,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "PortEntry",
    "scan_ports",
    "filter_entries",
    "kill_pid",
    "parse_windows_netstat",
    "parse_linux_ss",
    "parse_macos_lsof",
]
