# portwatch

**Zero-dependency, cross-platform local port & process inspector, killer, and live web dashboard** built with Python 3.9+ standard library only.

Stop googling `netstat -ano` vs `ss -tulnp` vs `lsof -i -P -n` every time port `3000` or `8080` is already in use.

## Features

- **Zero external dependencies** — runs anywhere with Python 3.9+ (`netstat`/`tasklist` on Windows, `ss` on Linux, `lsof` on macOS).
- **Clean CLI table, JSON, and CSV output** — script-friendly for automation and pipes.
- **Instant filtering** — filter by exact port (`-p 8080`), range (`-p 3000-3999`), protocol (`--proto tcp`), or process/address search (`-s node`).
- **One-command port killer** — terminate whatever is occupying a port with `portwatch --kill 3000` (with confirmation prompt or `--yes --force`).
- **Live terminal watch mode** — `portwatch --watch 2` refreshes every 2 seconds.
- **Built-in localhost web dashboard** — `portwatch --web` starts a lightweight dark UI + JSON API at `http://127.0.0.1:8765`.

## Quick Start

```bash
# Run directly without installing
python -m portwatch

# Or install editable as a CLI command
pip install -e .
portwatch
```

## Usage Examples

```bash
# List all listening ports
portwatch

# Include ESTABLISHED / TIME_WAIT sockets too
portwatch --all

# Inspect a specific port or range
portwatch -p 8080
portwatch -p 3000-3999

# Search by process name or PID
portwatch -s python

# Export as JSON or CSV
portwatch --format json
portwatch --format csv

# Kill the process listening on port 3000
portwatch --kill 3000
portwatch --kill 3000 --force --yes

# Live terminal monitor (refresh every 2 seconds)
portwatch --watch 2

# Launch live localhost web dashboard (default http://127.0.0.1:8765)
portwatch --web
portwatch --web --web-port 9090
```

## HTTP API (when running `--web`)

| Endpoint | Method | Description |
| --- | --- | --- |
| `/` | `GET` | Built-in live dark HTML dashboard |
| `/api/ports` | `GET` | JSON list of sockets (`?all=1&search=node&port=3000-9000&proto=tcp`) |
| `/api/kill` | `POST` | Terminate a PID (`{"pid": 1234, "force": true}`, requires `X-Portwatch-Action: kill` header) |

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT
