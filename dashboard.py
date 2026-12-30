"""Local Flask dashboard for viewing recon-tool JSON scan findings."""

import json
from pathlib import Path
from typing import Dict, Tuple

from flask import Flask, jsonify, render_template, request

BASE_DIR = Path(__file__).resolve().parent
RESULTS_FILE = BASE_DIR / "results.json"
VALID_SEVERITIES = ("CRITICAL", "MEDIUM", "INFO", "LOW")

app = Flask(__name__, template_folder=str(BASE_DIR / "templates"))


def load_results() -> Tuple[Dict, list]:
    """Load metadata and findings from results.json safely."""
    if not RESULTS_FILE.exists():
        return {"status": "idle", "targets_count": 0}, []

    try:
        with open(RESULTS_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return {"status": "error", "targets_count": 0}, []

    metadata = data.get("metadata", {})
    findings = data.get("findings", [])
    if not isinstance(metadata, dict):
        metadata = {}
    if not isinstance(findings, list):
        findings = []
    return metadata, findings


@app.route("/")
def index():
    """Render the live monitoring dashboard."""
    return render_template("index.html")


@app.route("/api/findings")
def api_findings():
    """Return scan metadata, severity counts, and optionally filtered findings."""
    metadata, all_findings = load_results()

    counts = {level: 0 for level in VALID_SEVERITIES}
    for item in all_findings:
        sev = str(item.get("severity", "LOW")).upper()
        if sev in counts:
            counts[sev] += 1
        else:
            counts["LOW"] += 1
    counts["ALL"] = len(all_findings)

    severity_filter = request.args.get("severity", "ALL").strip().upper()
    if severity_filter != "ALL" and severity_filter in VALID_SEVERITIES:
        filtered = [
            item
            for item in all_findings
            if str(item.get("severity", "LOW")).upper() == severity_filter
        ]
    else:
        filtered = all_findings

    return jsonify(
        {
            "metadata": metadata,
            "counts": counts,
            "findings": filtered,
        }
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
