"""Command-line interface for portwatch."""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
import time
from typing import List, Optional, Sequence

from . import __version__
from .dashboard import serve_dashboard
from .scanner import PortEntry, kill_pid, parse_port_spec, scan_ports


def format_table(entries: Sequence[PortEntry]) -> str:
    """Render entries as an aligned plain-text table."""
    if not entries:
        return "No matching ports found."

    headers = ("PORT", "PROTO", "ADDRESS", "STATE", "PID", "PROCESS")
    rows = [
        (
            str(e.port),
            e.protocol,
            e.local_address,
            e.state,
            str(e.pid),
            e.process_name,
        )
        for e in entries
    ]
    widths = [
        max(len(headers[i]), *(len(r[i]) for r in rows))
        for i in range(len(headers))
    ]
    sep = "  "
    lines = [
        sep.join(headers[i].ljust(widths[i]) for i in range(len(headers))),
        sep.join("-" * widths[i] for i in range(len(headers))),
    ]
    for row in rows:
        lines.append(sep.join(row[i].ljust(widths[i]) for i in range(len(headers))))
    return "\n".join(lines)


def format_json(entries: Sequence[PortEntry]) -> str:
    return json.dumps([e.to_dict() for e in entries], indent=2)


def format_csv(entries: Sequence[PortEntry]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["port", "protocol", "local_address", "state", "pid", "process_name"])
    for e in entries:
        writer.writerow([e.port, e.protocol, e.local_address, e.state, e.pid, e.process_name])
    return buf.getvalue().rstrip("\n")


def render_entries(entries: Sequence[PortEntry], fmt: str) -> str:
    if fmt == "json":
        return format_json(entries)
    if fmt == "csv":
        return format_csv(entries)
    return format_table(entries)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portwatch",
        description="Zero-dependency cross-platform local port & process inspector, killer, and web monitor.",
    )
    parser.add_argument("-a", "--all", action="store_true", help="Include non-listening connections")
    parser.add_argument("-p", "--port", type=str, default=None, help="Filter by port or range (e.g. 8080 or 3000-3999)")
    parser.add_argument("--proto", choices=["tcp", "udp"], default=None, help="Filter by protocol")
    parser.add_argument("-s", "--search", type=str, default=None, help="Filter by process name, address, or PID")
    parser.add_argument("-f", "--format", choices=["table", "json", "csv"], default="table", help="Output format")
    parser.add_argument("-k", "--kill", type=int, default=None, metavar="PORT", help="Kill process(es) listening on PORT")
    parser.add_argument("--force", action="store_true", help="Force-kill process (SIGKILL / taskkill /F)")
    parser.add_argument("-y", "--yes", action="store_true", help="Skip confirmation prompt for --kill")
    parser.add_argument("-w", "--watch", type=float, default=None, metavar="SECONDS", help="Refresh output every N seconds")
    parser.add_argument("--web", action="store_true", help="Start built-in live localhost web dashboard")
    parser.add_argument("--web-port", type=int, default=8765, help="Port for --web dashboard (default: 8765)")
    parser.add_argument("--version", action="version", version=f"portwatch {__version__}")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.web:
        serve_dashboard(host="127.0.0.1", port=args.web_port)
        return 0

    port_range = None
    if args.port:
        try:
            port_range = parse_port_spec(args.port)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    if args.kill is not None:
        targets = scan_ports(include_all=False, port_range=(args.kill, args.kill))
        if not targets:
            print(f"No listening process found on port {args.kill}.")
            return 1
        pids = sorted({t.pid for t in targets if t.pid > 0})
        if not pids:
            print(f"Found socket on port {args.kill}, but no accessible PID (try running elevated).")
            return 1

        print(format_table(targets))
        if not args.yes:
            reply = input(f"\nTerminate PID(s) {', '.join(map(str, pids))}? [y/N]: ").strip().lower()
            if reply not in ("y", "yes"):
                print("Cancelled.")
                return 0

        exit_code = 0
        for pid in pids:
            ok, msg = kill_pid(pid, force=args.force)
            print(f"[{'OK' if ok else 'ERR'}] PID {pid}: {msg}")
            if not ok:
                exit_code = 1
        return exit_code

    if args.watch is not None:
        interval = max(0.5, args.watch)
        try:
            while True:
                entries = scan_ports(
                    include_all=args.all,
                    protocol=args.proto,
                    port_range=port_range,
                    search=args.search,
                )
                sys.stdout.write("\033[2J\033[H")
                print(f"portwatch {__version__} — {len(entries)} sockets (refresh {interval:.1f}s, Ctrl+C to stop)\n")
                print(render_entries(entries, args.format))
                sys.stdout.flush()
                time.sleep(interval)
        except KeyboardInterrupt:
            return 0

    entries = scan_ports(
        include_all=args.all,
        protocol=args.proto,
        port_range=port_range,
        search=args.search,
    )
    print(render_entries(entries, args.format))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
