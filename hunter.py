"""Concurrent HTTP sensitive path & misconfiguration scanner."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import threading
from typing import Dict, List

from colorama import Fore, init
import requests
import urllib3

init(autoreset=True)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_TARGETS_FILE = BASE_DIR / "targets.txt"
DEFAULT_OUTPUT_FILE = BASE_DIR / "results.json"

# Common sensitive paths to check on each target
PATHS = [
    "/",
    "/robots.txt",
    "/.env",
    "/.git/config",
    "/.ssh/id_rsa",
    "/phpinfo.php",
    "/config.php.bak",
    "/.env.bak",
    "/backup.sql",
    "/db.sql",
    "/.vscode/sftp.json",
    "/actuator/env",
    "/.htaccess",
    "/server-status",
]

SOFT_404_KEYWORDS = (
    "404",
    "not found",
    "error page",
    "page not found",
)

USER_AGENT = "recon-tool/2.1 (+educational-security-research)"


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).isoformat()


def classify_severity(path: str) -> str:
    """Assign a severity level based on the matched URL path."""
    path_lower = path.lower()
    if any(
        token in path_lower
        for token in (".env", ".git", ".ssh", "id_rsa", "config.php.bak", "backup.sql", "db.sql", "sftp.json")
    ):
        return "CRITICAL"
    if any(token in path_lower for token in ("phpinfo", "actuator", "server-status", ".htaccess")):
        return "MEDIUM"
    if "robots.txt" in path_lower:
        return "INFO"
    return "LOW"


def normalize_target_urls(raw_target: str) -> List[str]:
    """Expand a bare hostname into both HTTPS and HTTP base URLs."""
    target = raw_target.strip()
    if not target or target.startswith("#"):
        return []
    if target.startswith(("http://", "https://")):
        return [target.rstrip("/")]
    return [f"https://{target.rstrip('/')}", f"http://{target.rstrip('/')}"]


def save_results(output_path: Path, metadata: Dict, findings: List[Dict]) -> None:
    """Atomically write structured scan results to a JSON file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "metadata": metadata,
        "findings": findings,
    }
    tmp_path = output_path.with_suffix(output_path.suffix + ".tmp")
    with open(tmp_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
    tmp_path.replace(output_path)


def scan_target(
    raw_target: str,
    timeout: float,
    verify_ssl: bool,
    output_path: Path,
    metadata: Dict,
    findings: List[Dict],
    lock: threading.Lock,
) -> None:
    """Probe all configured sensitive paths for a single target."""
    base_urls = normalize_target_urls(raw_target)
    if not base_urls:
        return

    headers = {"User-Agent": USER_AGENT}

    with requests.Session() as session:
        session.headers.update(headers)
        for base_url in base_urls:
            for path in PATHS:
                url = base_url + path
                try:
                    response = session.get(
                        url,
                        timeout=timeout,
                        allow_redirects=False,
                        verify=verify_ssl,
                    )
                except requests.RequestException:
                    continue

                if response.status_code != 200:
                    continue

                content_lower = response.text.lower()
                if any(keyword in content_lower for keyword in SOFT_404_KEYWORDS):
                    continue

                severity = classify_severity(path)
                finding = {
                    "url": url,
                    "target": raw_target.strip(),
                    "path": path,
                    "status_code": response.status_code,
                    "size": len(response.content),
                    "severity": severity,
                    "discovered_at": utc_now_iso(),
                }

                print(f"{Fore.GREEN}[+] FOUND [{severity}]: {url} (Size: {finding['size']})")

                with lock:
                    findings.append(finding)
                    save_results(output_path, metadata, findings)


def load_targets(targets_path: Path) -> List[str]:
    """Read non-empty, non-comment targets from a text file."""
    with open(targets_path, "r", encoding="utf-8") as handle:
        return [
            line.strip()
            for line in handle
            if line.strip() and not line.strip().startswith("#")
        ]


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Concurrent HTTP sensitive path & misconfiguration scanner."
    )
    parser.add_argument(
        "-t",
        "--targets",
        type=Path,
        default=DEFAULT_TARGETS_FILE,
        help="Path to the target list file (default: targets.txt in project root).",
    )
    parser.add_argument(
        "-w",
        "--threads",
        type=int,
        default=20,
        help="Maximum number of concurrent worker threads (default: 20).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="HTTP request timeout in seconds (default: 5.0).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_FILE,
        help="Path to the JSON output file (default: results.json in project root).",
    )
    parser.add_argument(
        "--verify-ssl",
        action="store_true",
        help="Enable TLS/SSL certificate verification (disabled by default).",
    )
    return parser.parse_args()


def main() -> int:
    """Run the scanner using CLI options."""
    args = parse_args()

    if args.threads < 1:
        print(f"{Fore.RED}[!] Error: --threads must be at least 1.")
        return 1
    if args.timeout <= 0:
        print(f"{Fore.RED}[!] Error: --timeout must be greater than 0.")
        return 1

    targets_path = args.targets.resolve()
    output_path = args.output.resolve()

    if not targets_path.exists():
        print(f"{Fore.RED}[!] Error: targets file not found: {targets_path}")
        print(f"{Fore.YELLOW}[*] Tip: copy targets.example.txt to targets.txt and add authorized targets.")
        return 1

    if not args.verify_ssl:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    targets = load_targets(targets_path)
    if not targets:
        print(f"{Fore.YELLOW}[!] No valid targets found in {targets_path}.")
        return 0

    findings: List[Dict] = []
    lock = threading.Lock()
    metadata = {
        "scanner": "recon-tool",
        "version": "2.1",
        "started_at": utc_now_iso(),
        "finished_at": None,
        "targets_count": len(targets),
        "paths_per_target": len(PATHS),
        "threads": args.threads,
        "timeout": args.timeout,
        "verify_ssl": args.verify_ssl,
        "status": "running",
    }

    # Initialize output file with a clean structure for the dashboard
    save_results(output_path, metadata, findings)

    print(f"{Fore.MAGENTA}=============================================")
    print(f"{Fore.WHITE}   RECON-TOOL SCANNER v2.1")
    print(f"{Fore.MAGENTA}=============================================")
    print(
        f"{Fore.CYAN}>>> Starting scan: {len(targets)} target(s), "
        f"{args.threads} thread(s), timeout={args.timeout}s, verify_ssl={args.verify_ssl}"
    )

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        for target in targets:
            executor.submit(
                scan_target,
                target,
                args.timeout,
                args.verify_ssl,
                output_path,
                metadata,
                findings,
                lock,
            )

    with lock:
        metadata["finished_at"] = utc_now_iso()
        metadata["status"] = "completed"
        save_results(output_path, metadata, findings)

    print(
        f"\n{Fore.CYAN}>>> Scan complete. {len(findings)} finding(s) saved to '{output_path}'."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
