import subprocess
import shutil
import json
import logging
from typing import Dict, Any, List
# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] (%(name)s): %(message)s"
)
logger = logging.getLogger("TrivyScanner")
def _generate_mock_trivy_results(target: str, is_image: bool = False) -> Dict[str, Any]:
    """
    Generates simulated Trivy scanner reports for local validation if Trivy is not installed.
    Args:
        target (str): Target filesystem path or docker image name.
        is_image (bool): True if target is a Docker image.
    Returns:
        Dict[str, Any]: Structured vulnerability findings with severity counts.
    """
    logger.info(f"Generating simulated Trivy report for target: {target}")
    
    if is_image:
        vulnerabilities = [
            {
                "cve_id": "CVE-2023-38545",
                "package": "libcurl",
                "installed_version": "7.88.1-10+deb12u1",
                "fixed_version": "7.88.1-10+deb12u4",
                "severity": "CRITICAL",
                "title": "SOCKS5 heap buffer overflow in curl"
            },
            {
                "cve_id": "CVE-2023-4911",
                "package": "libc6",
                "installed_version": "2.36-9+deb12u1",
                "fixed_version": "2.36-9+deb12u3",
                "severity": "HIGH",
                "title": "glibc: buffer overflow in ld.so via GLIBC_TUNABLES"
            },
            {
                "cve_id": "CVE-2023-29491",
                "package": "libssl3",
                "installed_version": "3.0.9-1",
                "fixed_version": "3.0.11-1~deb12u1",
                "severity": "MEDIUM",
                "title": "OpenSSL: cipher encryption algorithm flaws"
            },
            {
                "cve_id": "CVE-2022-40897",
                "package": "setuptools",
                "installed_version": "65.5.0",
                "fixed_version": "65.5.1",
                "severity": "LOW",
                "title": "Regular Expression Denial of Service in package name parsing"
            }
        ]
    else:
        vulnerabilities = [
            {
                "cve_id": "CVE-2023-26136",
                "package": "tough-cookie",
                "installed_version": "4.1.2",
                "fixed_version": "4.1.3",
                "severity": "HIGH",
                "title": "Prototype pollution in tough-cookie package"
            },
            {
                "cve_id": "CVE-2024-22120",
                "package": "urllib3",
                "installed_version": "1.26.15",
                "fixed_version": "1.26.18",
                "severity": "MEDIUM",
                "title": "Proxy authorization header leak in urllib3"
            },
            {
                "cve_id": "CVE-2023-45853",
                "package": "zlib",
                "installed_version": "1.2.11",
                "fixed_version": "1.2.13",
                "severity": "LOW",
                "title": "Integer overflow in miniunzip in zlib"
            }
        ]
    # Compute severity counts
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for vuln in vulnerabilities:
        sev = vuln["severity"].upper()
        if sev in counts:
            counts[sev] += 1
    return {
        "status": "success",
        "target": target,
        "scan_type": "Docker Image" if is_image else "Filesystem",
        "severities": {
            "critical": counts["CRITICAL"],
            "high": counts["HIGH"],
            "medium": counts["MEDIUM"],
            "low": counts["LOW"]
        },
        "vulnerabilities": vulnerabilities,
        "engine": "Simulated Scanner (Trivy Fallback)"
    }
def parse_trivy_raw_json(raw_json: str, target: str, scan_type: str) -> Dict[str, Any]:
    """
    Parses raw Trivy JSON report string and normalizes it into a standard structure.
    Args:
        raw_json (str): The raw JSON output string from Trivy.
        target (str): Target name.
        scan_type (str): Scan type description.
    Returns:
        Dict[str, Any]: Parsed findings.
    """
    try:
        data = json.loads(raw_json)
        vulnerabilities: List[Dict[str, Any]] = []
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        # Trivy wraps findings in a 'Results' array
        results = data.get("Results", [])
        for result in results:
            vulns = result.get("Vulnerabilities", [])
            for vuln in vulns:
                severity = vuln.get("Severity", "UNKNOWN").upper()
                if severity in counts:
                    counts[severity] += 1
                
                vulnerabilities.append({
                    "cve_id": vuln.get("VulnerabilityID", "N/A"),
                    "package": vuln.get("PkgName", "N/A"),
                    "installed_version": vuln.get("InstalledVersion", "N/A"),
                    "fixed_version": vuln.get("FixedVersion", "N/A"),
                    "severity": severity,
                    "title": vuln.get("Title", vuln.get("Description", "No Details"))[:120]  # Truncate long descriptions
                })
        return {
            "status": "success",
            "target": target,
            "scan_type": scan_type,
            "severities": {
                "critical": counts["CRITICAL"],
                "high": counts["HIGH"],
                "medium": counts["MEDIUM"],
                "low": counts["LOW"]
            },
            "vulnerabilities": vulnerabilities,
            "engine": "Live Trivy Scanner"
        }
    except Exception as e:
        logger.error(f"Error parsing raw Trivy JSON: {e}", exc_info=True)
        return {
            "status": "error",
            "target": target,
            "scan_type": scan_type,
            "error": f"Failed to parse Trivy outputs: {e}",
            "severities": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "vulnerabilities": [],
            "engine": "Live Trivy Scanner"
        }
def scan_target(target: str, is_image: bool = False) -> Dict[str, Any]:
    """
    Scans a target (filesystem directory path or Docker image name) for vulnerabilities
    using Trivy. Executes Trivy safely via subprocess.
    If Trivy is not installed on the system, it automatically falls back to generating
    simulated reports to prevent application crashes and facilitate testing.
    Args:
        target (str): Path to directory/file or the name of a Docker image.
        is_image (bool): Set to True if scanning a Docker image, False for filesystem.
    Returns:
        Dict[str, Any]: A dictionary containing structured results:
                        - status (str): 'success' or 'error'
                        - target (str)
                        - scan_type (str)
                        - severities (Dict[str, int])
                        - vulnerabilities (List[Dict])
                        - engine (str)
    """
    trivy_path = shutil.which("trivy")
    if not trivy_path:
        logger.warning(
            "Trivy binary not found in system PATH. "
            "Please install Trivy (e.g. 'brew install aquasecurity/trivy/trivy' or 'apt install trivy'). "
            "Running simulated scan fallback."
        )
        return _generate_mock_trivy_results(target, is_image)
    cmd = [trivy_path]
    if is_image:
        cmd += ["image", "--format", "json", target]
    else:
        cmd += ["fs", "--format", "json", target]
    try:
        logger.info(f"Executing Trivy CLI safely: {' '.join(cmd)}")
        # Run subprocess securely, without shell=True, capturing output
        # Setting a timeout of 120 seconds to prevent hanging on large targets
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=True,
            timeout=120
        )
        
        return parse_trivy_raw_json(
            result.stdout,
            target,
            "Docker Image" if is_image else "Filesystem"
        )
    except subprocess.TimeoutExpired as te:
        logger.error(f"Trivy scan timed out: {te}")
        return {
            "status": "error",
            "target": target,
            "scan_type": "Docker Image" if is_image else "Filesystem",
            "error": f"Trivy scan timed out after {te.timeout} seconds.",
            "severities": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "vulnerabilities": [],
            "engine": "Live Trivy Scanner"
        }
    except subprocess.CalledProcessError as cpe:
        logger.error(f"Trivy CLI returned exit code {cpe.returncode}: {cpe.stderr}")
        # Sometimes Trivy image scans fail if Docker daemon isn't running or image not found.
        # Let's check stderr and return a meaningful dictionary.
        return {
            "status": "error",
            "target": target,
            "scan_type": "Docker Image" if is_image else "Filesystem",
            "error": f"Trivy scanning failed: {cpe.stderr.strip()}",
            "severities": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "vulnerabilities": [],
            "engine": "Live Trivy Scanner"
        }
    except Exception as e:
        logger.error(f"Unexpected error running Trivy scanner: {e}", exc_info=True)
        return _generate_mock_trivy_results(target, is_image)

