"""Cross-platform local port and process scanner using only the Python standard library."""

from __future__ import annotations

import csv
import io
import os
import platform
import re
import signal
import subprocess
from dataclasses import asdict, dataclass
from typing import Dict, Iterable, List, Optional, Tuple


@dataclass(frozen=True)
class PortEntry:
    """Represents a single local socket/port binding and its owning process."""

    protocol: str
    local_address: str
    port: int
    state: str
    pid: int
    process_name: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _split_host_port(endpoint: str) -> Optional[Tuple[str, int]]:
    """Split an IPv4/IPv6 host:port endpoint into (host, port)."""
    endpoint = endpoint.strip()
    if not endpoint or endpoint == "*:*":
        return None

    # Bracketed IPv6: [::1]:8080 or [::]:443 or [::]:*
    if endpoint.startswith("["):
        close_idx = endpoint.rfind("]")
        if close_idx == -1:
            return None
        host = endpoint[1:close_idx]
        rest = endpoint[close_idx + 1 :]
        if not rest.startswith(":"):
            return None
        port_str = rest[1:]
    else:
        sep = endpoint.rfind(":")
        if sep == -1:
            return None
        host = endpoint[:sep]
        port_str = endpoint[sep + 1 :]

    # Strip interface zone id like %eth0 or %12
    if "%" in host:
        host = host.split("%", 1)[0]

    if not port_str.isdigit():
        return None
    return (host or "*", int(port_str))


def parse_windows_tasklist(tasklist_output: str) -> Dict[int, str]:
    """Parse `tasklist /FO CSV /NH` output into {pid: image_name}."""
    pid_map: Dict[int, str] = {}
    reader = csv.reader(io.StringIO(tasklist_output))
    for row in reader:
        if len(row) < 2:
            continue
        name = row[0].strip()
        pid_raw = row[1].strip()
        if pid_raw.isdigit():
            pid_map[int(pid_raw)] = name
    return pid_map


def parse_windows_netstat(
    netstat_output: str,
    tasklist_output: str = "",
) -> List[PortEntry]:
    """Parse Windows `netstat -ano` output combined with optional `tasklist` CSV."""
    pid_map = parse_windows_tasklist(tasklist_output) if tasklist_output else {}
    entries: List[PortEntry] = []

    for raw_line in netstat_output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[0].upper()
        if proto not in ("TCP", "UDP"):
            continue

        hp = _split_host_port(parts[1])
        if hp is None:
            continue
        host, port = hp

        if proto == "TCP":
            if len(parts) < 5 or not parts[4].isdigit():
                continue
            state = parts[3].upper()
            pid = int(parts[4])
        else:
            if not parts[3].isdigit():
                continue
            state = "LISTEN"
            pid = int(parts[3])

        proc_name = pid_map.get(pid, "System" if pid == 4 else "Unknown")
        entries.append(
            PortEntry(
                protocol=proto,
                local_address=host,
                port=port,
                state=state,
                pid=pid,
                process_name=proc_name,
            )
        )

    return _deduplicate_and_sort(entries)


_SS_PROC_RE = re.compile(r'"([^"]+)",pid=(\d+)')


def parse_linux_ss(ss_output: str) -> List[PortEntry]:
    """Parse Linux `ss -tulnp` or `ss -tunap` output."""
    entries: List[PortEntry] = []
    for raw_line in ss_output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("Netid") or line.startswith("State"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue

        proto_raw = parts[0].lower()
        if proto_raw.startswith("tcp"):
            proto = "TCP"
        elif proto_raw.startswith("udp"):
            proto = "UDP"
        else:
            continue

        state_raw = parts[1].upper()
        state = "LISTEN" if state_raw in ("LISTEN", "UNCONN") else state_raw
        hp = _split_host_port(parts[4])
        if hp is None:
            continue
        host, port = hp

        pid = 0
        proc_name = "Unknown"
        match = _SS_PROC_RE.search(line)
        if match:
            proc_name = match.group(1)
            pid = int(match.group(2))

        entries.append(
            PortEntry(
                protocol=proto,
                local_address=host,
                port=port,
                state=state,
                pid=pid,
                process_name=proc_name,
            )
        )

    return _deduplicate_and_sort(entries)


def parse_macos_lsof(lsof_output: str) -> List[PortEntry]:
    """Parse macOS/POSIX `lsof -i -P -n` output."""
    entries: List[PortEntry] = []
    for raw_line in lsof_output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("COMMAND"):
            continue
        parts = line.split()
        if len(parts) < 9:
            continue

        proc_name = parts[0].replace("\\x20", " ")
        if not parts[1].isdigit():
            continue
        pid = int(parts[1])

        proto = parts[7].upper()
        if proto not in ("TCP", "UDP"):
            continue

        name_field = " ".join(parts[8:])
        state = "LISTEN" if proto == "UDP" else "UNKNOWN"
        state_match = re.search(r"\(([^)]+)\)\s*$", name_field)
        if state_match:
            state = state_match.group(1).upper()
            name_field = name_field[: state_match.start()].strip()

        local_part = name_field.split("->", 1)[0].strip()
        hp = _split_host_port(local_part)
        if hp is None:
            continue
        host, port = hp

        entries.append(
            PortEntry(
                protocol=proto,
                local_address=host,
                port=port,
                state=state,
                pid=pid,
                process_name=proc_name,
            )
        )

    return _deduplicate_and_sort(entries)


def _deduplicate_and_sort(entries: Iterable[PortEntry]) -> List[PortEntry]:
    unique = list(dict.fromkeys(entries))
    unique.sort(key=lambda e: (e.port, e.protocol, e.pid, e.local_address))
    return unique


def parse_port_spec(spec: str) -> Tuple[int, int]:
    """Parse a port specification such as '8080' or '3000-3999'."""
    spec = spec.strip()
    if "-" in spec:
        lo_s, hi_s = spec.split("-", 1)
        lo, hi = int(lo_s), int(hi_s)
        if lo < 0 or hi > 65535 or lo > hi:
            raise ValueError(f"Invalid port range: {spec}")
        return (lo, hi)
    port = int(spec)
    if port < 0 or port > 65535:
        raise ValueError(f"Invalid port number: {spec}")
    return (port, port)


def filter_entries(
    entries: Iterable[PortEntry],
    *,
    include_all: bool = False,
    protocol: Optional[str] = None,
    port_range: Optional[Tuple[int, int]] = None,
    search: Optional[str] = None,
) -> List[PortEntry]:
    """Filter port entries by listening state, protocol, port range, and query."""
    proto_norm = protocol.upper() if protocol else None
    search_norm = search.lower().strip() if search else None

    result: List[PortEntry] = []
    for entry in entries:
        if not include_all and entry.state not in ("LISTEN", "LISTENING"):
            continue
        if proto_norm and entry.protocol != proto_norm:
            continue
        if port_range is not None:
            lo, hi = port_range
            if not (lo <= entry.port <= hi):
                continue
        if search_norm:
            haystack = f"{entry.process_name} {entry.local_address} {entry.port} {entry.pid}".lower()
            if search_norm not in haystack:
                continue
        result.append(entry)
    return result


def _run_cmd(args: List[str], timeout: float = 10.0) -> str:
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.stdout


def scan_ports(
    *,
    include_all: bool = False,
    protocol: Optional[str] = None,
    port_range: Optional[Tuple[int, int]] = None,
    search: Optional[str] = None,
) -> List[PortEntry]:
    """Scan local ports using native OS tooling (zero third-party dependencies)."""
    system = platform.system().lower()
    if system == "windows":
        netstat_out = _run_cmd(["netstat", "-ano"])
        tasklist_out = _run_cmd(["tasklist", "/FO", "CSV", "/NH"])
        entries = parse_windows_netstat(netstat_out, tasklist_out)
    elif system == "darwin":
        lsof_out = _run_cmd(["lsof", "-i", "-P", "-n"])
        entries = parse_macos_lsof(lsof_out)
    else:
        ss_flags = "-tunap" if include_all else "-tulnp"
        try:
            ss_out = _run_cmd(["ss", ss_flags])
            entries = parse_linux_ss(ss_out)
        except FileNotFoundError:
            lsof_out = _run_cmd(["lsof", "-i", "-P", "-n"])
            entries = parse_macos_lsof(lsof_out)

    return filter_entries(
        entries,
        include_all=include_all,
        protocol=protocol,
        port_range=port_range,
        search=search,
    )


def kill_pid(pid: int, *, force: bool = False) -> Tuple[bool, str]:
    """Terminate a process by PID cleanly across Windows and POSIX."""
    if pid <= 0:
        return False, f"Refusing to kill protected PID {pid}."
    if pid == os.getpid():
        return False, f"Refusing to kill portwatch's own PID {pid}."

    system = platform.system().lower()
    if system == "windows":
        cmd = ["taskkill", "/PID", str(pid)]
        if force:
            cmd.append("/F")
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        output = (proc.stdout or proc.stderr or "").strip()
        return proc.returncode == 0, output or f"Exit code {proc.returncode}"

    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        os.kill(pid, sig)
        return True, f"Sent {'SIGKILL' if force else 'SIGTERM'} to PID {pid}."
    except OSError as exc:
        return False, str(exc)
