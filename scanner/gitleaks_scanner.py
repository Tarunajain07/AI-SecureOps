import os
import json
import subprocess
import logging
from typing import List, Dict, Any
logger = logging.getLogger(__name__)
def _run_gitleaks(source_path: str) -> subprocess.CompletedProcess:
    """Execute Gitleaks with JSON output safely.
    Parameters:
        source_path: Path to the repository or directory to scan.
    Returns:
        CompletedProcess instance containing stdout/stderr.
    """
    cmd = [
    "gitleaks",
    "detect",
    "--source",
    source_path,
    "--no-git",
    "--report-format",
    "json",
    "--redact",
]
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
        )
        return result
    except FileNotFoundError as e:
        logger.error("Gitleaks binary not found: %s", e)
        raise
def _parse_gitleaks_output(output: str) -> List[Dict[str, Any]]:
    """Parse Gitleaks JSON output into a list of secret dictionaries."""
    try:
        data = json.loads(output)
    except json.JSONDecodeError as e:
        logger.error("Failed to decode Gitleaks JSON output: %s", e)
        return []

    if isinstance(data, list):
        results = data
    elif isinstance(data, dict):
        results = data.get("Results", [])
    else:
        results = []

    secrets = []
    for item in results:
        secrets.append({
            "rule_id": item.get("RuleID"),
            "description": item.get("Description"),
            "file_path": item.get("File"),
            "start_line": item.get("StartLine"),
            "end_line": item.get("EndLine"),
            "secret": item.get("Secret"),
            "commit": item.get("Commit"),
        })

    return secrets
def scan_secrets(source_path: str):
    """
    Scan a directory for secrets using Gitleaks.
    Returns a dictionary containing status and findings.
    """
    try:
        result = _run_gitleaks(source_path)

        secrets = []

        if result.stdout:
            secrets = _parse_gitleaks_output(result.stdout)

        return {
            "status": "success",
            "secrets": secrets
        }

    except Exception as e:
        logger.error("Gitleaks scan failed: %s", e)

        return {
            "status": "error",
            "message": str(e),
            "secrets": []
        }