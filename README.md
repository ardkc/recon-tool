[English](README.md) | [Türkçe](README.tr.md)

# recon-tool

A lightweight, cross-platform HTTP sensitive path scanner paired with a local Flask monitoring dashboard.

## Legal Disclaimer / Ethical Use Only

> **Important:** This tool is provided strictly for **educational purposes and authorized security testing** on systems you own or have explicit written permission to assess. Scanning third-party systems without prior authorization may be illegal. The author assumes no liability for misuse or damage caused by this software.

## Features

- **Concurrent Path Scanner (`hunter.py`):** Probes 14 common sensitive files and endpoints (e.g., `/.env`, `/.git/config`, `/robots.txt`, `/phpinfo.php`, `/actuator/env`, `/backup.sql`).
- **Thread-Safe JSON Output:** Uses a `threading.Lock` and atomic file writes to keep `results.json` valid for live reads.
- **Configurable CLI:** Supports `--targets`, `--threads`, `--timeout`, `--output`, and `--verify-ssl` via `argparse`.
- **Local Live Dashboard (`dashboard.py`):** Flask app bound to `127.0.0.1:5000` with `debug=False`, serving `templates/index.html` and a `/api/findings` JSON API polled every 5 seconds via `fetch()`.
- **Severity Filtering:** Filter findings interactively by `ALL`, `CRITICAL`, `MEDIUM`, `INFO`, and `LOW`.

## Project Structure

```text
recon-tool/
├── hunter.py             # Concurrent HTTP path scanner (CLI)
├── dashboard.py          # Local Flask dashboard & /api/findings endpoint
├── templates/
│   └── index.html        # Frontend UI with fetch polling & severity filters
├── targets.example.txt   # Safe lab target examples
├── requirements.txt      # Python dependencies
├── .gitignore
├── README.md
└── README.tr.md
```

## Installation

```bash
python -m venv .venv
# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt
```

## Usage

1. Copy the example target file and keep only authorized targets:

```bash
# Windows (PowerShell)
Copy-Item targets.example.txt targets.txt
# Linux / macOS
cp targets.example.txt targets.txt
```

2. Run the scanner:

```bash
python hunter.py --targets targets.txt --threads 20 --timeout 5 --output results.json
```

Available CLI options:

| Flag | Default | Description |
|------|---------|-------------|
| `-t`, `--targets` | `targets.txt` | Path to the target list file |
| `-w`, `--threads` | `20` | Maximum concurrent worker threads |
| `--timeout` | `5.0` | HTTP request timeout in seconds |
| `-o`, `--output` | `results.json` | Path to the JSON output file |
| `--verify-ssl` | `False` | Enable TLS/SSL certificate verification |

3. Start the local dashboard in a separate terminal:

```bash
python dashboard.py
```

Open `http://127.0.0.1:5000` in your browser. The dashboard automatically polls `/api/findings` every 5 seconds without reloading the page.

## Limitations

- **Fixed Path List:** Checks a small built-in wordlist of 14 paths; it does not support custom wordlists via CLI yet.
- **Basic Soft-404 Detection:** Relies on keyword matching (`"404"`, `"not found"`, `"error page"`, `"page not found"`), which may produce false positives on custom error pages or false negatives on valid files containing those words.
- **No Content Verification:** Reports `HTTP 200` responses without validating whether a file truly contains sensitive content (e.g., an actual `.env` file vs. an SPA fallback page).
- **No Rate Limiting:** High `--threads` values can trigger WAFs or overload small servers.
- **Redirects Ignored:** Requests use `allow_redirects=False`, so endpoints behind `301`/`302` redirects are skipped.
- **SSL Verification Off by Default:** Use `--verify-ssl` when scanning environments with valid certificates.
