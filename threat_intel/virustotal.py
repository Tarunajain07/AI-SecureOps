"""
VirusTotal threat intelligence client.
Checks an IP against the VirusTotal v3 API and returns
the count of malicious/suspicious engine verdicts.
Environment variable:
    VIRUSTOTAL_KEY — Your VirusTotal API key.
Usage:
    from threat_intel.virustotal import check_ip
    result = check_ip("8.8.8.8")
"""
import os
import logging
from typing import Any, Dict
import requests
logger = logging.getLogger(__name__)
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
_TIMEOUT = 8  # seconds
def check_ip(ip: str) -> Dict[str, Any]:
    """Query VirusTotal v3 for the given IP address.
    Parameters
    ----------
    ip : str
        IPv4 address to evaluate.
    Returns
    -------
    dict with keys:
        ip, malicious_votes, suspicious_votes, harmless_votes,
        reputation, country, as_owner, error.
    """
    api_key = os.getenv("VIRUSTOTAL_KEY", "").strip()
    if not api_key:
        logger.warning("VIRUSTOTAL_KEY not set — returning mock result for %s", ip)
        return _mock_result(ip)
    try:
        resp = requests.get(
            VT_URL.format(ip=ip),
            headers={"x-apikey": api_key},
            timeout=_TIMEOUT,
        )
        resp.raise_for_status()
        attrs: Dict[str, Any] = resp.json().get("data", {}).get("attributes", {})
        stats: Dict[str, int] = attrs.get("last_analysis_stats", {})
        return {
            "ip": ip,
            "malicious_votes": stats.get("malicious", 0),
            "suspicious_votes": stats.get("suspicious", 0),
            "harmless_votes": stats.get("harmless", 0),
            "reputation": attrs.get("reputation", 0),
            "country": attrs.get("country", "??"),
            "as_owner": attrs.get("as_owner", ""),
            "error": None,
        }
    except requests.Timeout:
        logger.error("VirusTotal request timed out for IP %s", ip)
        return {**_mock_result(ip), "error": "Timeout"}
    except requests.HTTPError as exc:
        logger.error("VirusTotal HTTP error for %s: %s", ip, exc)
        return {**_mock_result(ip), "error": str(exc)}
    except Exception as exc:
        logger.exception("Unexpected error querying VirusTotal for %s", ip)
        return {**_mock_result(ip), "error": str(exc)}
def _mock_result(ip: str) -> Dict[str, Any]:
    """Return a safe zero-score result when the API is unavailable."""
    return {
        "ip": ip,
        "malicious_votes": 0,
        "suspicious_votes": 0,
        "harmless_votes": 0,
        "reputation": 0,
        "country": "??",
        "as_owner": "",
        "error": "API key missing or request failed",
    }
