"""Built-in zero-dependency localhost live HTTP dashboard for portwatch."""

from __future__ import annotations

import json
import platform
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import parse_qs, urlparse

from .scanner import kill_pid, parse_port_spec, scan_ports

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>portwatch — Local Port Monitor</title>
  <style>
    :root {
      --bg: #0e1014;
      --surface: #161922;
      --border: #262b38;
      --text: #eceff4;
      --muted: #8b93a7;
      --accent: #38bdf8;
      --danger: #ef4444;
      --ok: #22c55e;
      --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.45;
    }
    .wrap { max-width: 1120px; margin: 0 auto; padding: 28px 20px 48px; }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: baseline;
      justify-content: space-between;
      gap: 12px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
      margin-bottom: 20px;
    }
    h1 { margin: 0; font-size: 20px; letter-spacing: -0.02em; font-weight: 650; }
    h1 span { color: var(--accent); font-family: var(--mono); }
    .meta { font-size: 13px; color: var(--muted); font-family: var(--mono); }
    .controls {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      margin-bottom: 16px;
    }
    input[type="search"] {
      flex: 1 1 260px;
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 9px 12px;
      border-radius: 6px;
      font-size: 14px;
      outline: none;
    }
    input[type="search"]:focus { border-color: var(--accent); }
    label.toggle {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 13px;
      color: var(--muted);
      cursor: pointer;
      user-select: none;
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 8px 12px;
      border-radius: 6px;
    }
    button {
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 8px 12px;
      border-radius: 6px;
      font-size: 13px;
      cursor: pointer;
    }
    button:hover { border-color: var(--accent); }
    button.kill {
      padding: 4px 9px;
      font-size: 12px;
      color: #fca5a5;
      border-color: #4c1d24;
      background: #231116;
    }
    button.kill:hover { background: var(--danger); color: #fff; border-color: var(--danger); }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
    }
    table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
    th, td { text-align: left; padding: 10px 14px; border-bottom: 1px solid var(--border); }
    th {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      background: #12151d;
    }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: rgba(255, 255, 255, 0.02); }
    .mono { font-family: var(--mono); font-variant-numeric: tabular-nums; }
    .port { font-weight: 700; color: var(--accent); }
    .badge {
      display: inline-block;
      font-family: var(--mono);
      font-size: 11px;
      padding: 2px 7px;
      border-radius: 4px;
      border: 1px solid var(--border);
    }
    .listen { color: var(--ok); border-color: rgba(34, 197, 94, 0.35); }
    .toast {
      margin-top: 12px;
      font-size: 13px;
      font-family: var(--mono);
      color: var(--muted);
      min-height: 20px;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1><span>portwatch</span> Local Port Monitor</h1>
      <div class="meta" id="meta">Loading...</div>
    </header>
    <div class="controls">
      <input id="search" type="search" placeholder="Filter by port, process, address, or PID..." />
      <label class="toggle"><input id="all" type="checkbox" /> Include non-listening</label>
      <label class="toggle"><input id="auto" type="checkbox" checked /> Auto-refresh (2s)</label>
      <button id="refresh">Refresh</button>
    </div>
    <div class="card">
      <table>
        <thead>
          <tr>
            <th>Port</th>
            <th>Proto</th>
            <th>Address</th>
            <th>State</th>
            <th>PID</th>
            <th>Process</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
    <div class="toast" id="toast"></div>
  </div>
  <script>
    const rowsEl = document.getElementById('rows');
    const metaEl = document.getElementById('meta');
    const toastEl = document.getElementById('toast');
    const searchEl = document.getElementById('search');
    const allEl = document.getElementById('all');
    const autoEl = document.getElementById('auto');

    function esc(s) {
      return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }

    async function load() {
      const q = new URLSearchParams();
      if (allEl.checked) q.set('all', '1');
      if (searchEl.value.trim()) q.set('search', searchEl.value.trim());
      const res = await fetch('/api/ports?' + q.toString());
      const data = await res.json();
      metaEl.textContent = `${data.platform} · ${data.count} sockets · updated ${new Date(data.timestamp * 1000).toLocaleTimeString()}`;
      if (!data.ports.length) {
        rowsEl.innerHTML = '<tr><td colspan="7" style="color:var(--muted);text-align:center;padding:24px;">No matching sockets found.</td></tr>';
        return;
      }
      rowsEl.innerHTML = data.ports.map(p => `
        <tr>
          <td class="mono port">:${p.port}</td>
          <td class="mono">${esc(p.protocol)}</td>
          <td class="mono">${esc(p.local_address)}</td>
          <td><span class="badge ${p.state.startsWith('LISTEN') ? 'listen' : ''}">${esc(p.state)}</span></td>
          <td class="mono">${p.pid}</td>
          <td>${esc(p.process_name)}</td>
          <td><button class="kill" data-pid="${p.pid}" data-name="${esc(p.process_name)}" data-port="${p.port}">Kill</button></td>
        </tr>
      `).join('');
    }

    rowsEl.addEventListener('click', async (ev) => {
      const btn = ev.target.closest('button.kill');
      if (!btn) return;
      const pid = Number(btn.dataset.pid);
      const name = btn.dataset.name;
      const port = btn.dataset.port;
      if (!confirm(`Terminate ${name} (PID ${pid}) on port :${port}?`)) return;
      const res = await fetch('/api/kill', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Portwatch-Action': 'kill' },
        body: JSON.stringify({ pid, force: true })
      });
      const out = await res.json();
      toastEl.textContent = out.message || (out.ok ? 'Terminated.' : 'Failed.');
      load();
    });

    document.getElementById('refresh').addEventListener('click', load);
    searchEl.addEventListener('input', load);
    allEl.addEventListener('change', load);
    load();
    setInterval(() => { if (autoEl.checked) load(); }, 2000);
  </script>
</body>
</html>
"""


class _DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: object) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/":
            body = DASHBOARD_HTML.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/api/ports":
            qs = parse_qs(parsed.query)
            include_all = qs.get("all", ["0"])[0] in ("1", "true", "yes")
            search = qs.get("search", [None])[0]
            proto = qs.get("proto", [None])[0]
            port_spec = qs.get("port", [None])[0]
            port_range = None
            if port_spec:
                try:
                    port_range = parse_port_spec(port_spec)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

            entries = scan_ports(
                include_all=include_all,
                protocol=proto,
                port_range=port_range,
                search=search,
            )
            self._send_json(
                HTTPStatus.OK,
                {
                    "platform": platform.system(),
                    "timestamp": time.time(),
                    "count": len(entries),
                    "ports": [e.to_dict() for e in entries],
                },
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/api/kill":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        if self.headers.get("X-Portwatch-Action") != "kill":
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "message": "Missing required X-Portwatch-Action header."},
            )
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(min(length, 4096))
        try:
            data = json.loads(raw.decode("utf-8"))
            pid = int(data["pid"])
            force = bool(data.get("force", False))
        except (ValueError, KeyError, TypeError):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "message": "Expected JSON payload with integer 'pid'."},
            )
            return

        ok, msg = kill_pid(pid, force=force)
        self._send_json(
            HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST,
            {"ok": ok, "pid": pid, "message": msg},
        )


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    """Create a configured localhost ThreadingHTTPServer for portwatch."""
    return ThreadingHTTPServer((host, port), _DashboardHandler)


def serve_dashboard(host: str = "127.0.0.1", port: int = 8765) -> Optional[int]:
    """Run the localhost dashboard until KeyboardInterrupt."""
    server = create_server(host, port)
    actual_port = server.server_address[1]
    print(f"portwatch dashboard listening on http://{host}:{actual_port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down portwatch dashboard.")
    finally:
        server.server_close()
    return actual_port
