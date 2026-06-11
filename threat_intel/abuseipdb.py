"""
AbuseIPDB threat intelligence client.
Checks an IP address against the AbuseIPDB database and returns
a confidence score plus metadata.
Environment variable:
    ABUSEIPDB_KEY — Your AbuseIPDB v2 API key.
Usage:
    from threat_intel.abuseipdb import check_ip
    result = check_ip("185.220.101.45")
"""
import os
import logging
from typing import Any, Dict
import requests
logger = logging.getLogger(__name__)
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
_TIMEOUT = 6  # seconds
def check_ip(ip: str) -> Dict[str, Any]:
    """Query AbuseIPDB for the given IP address.
    Parameters
    ----------
    ip : str
        IPv4 or IPv6 address to evaluate.
    Returns
    -------
    dict with keys:
        ip, score (0–100), country, is_malicious, domain,
        total_reports, isp, usage_type, error (on failure).
    """
    api_key = os.getenv("ABUSEIPDB_KEY", "").strip()
    if not api_key:
        logger.warning("ABUSEIPDB_KEY not set — returning mock result for %s", ip)
        return _mock_result(ip)
    try:
        resp = requests.get(
            ABUSEIPDB_URL,
            headers={"Key": api_key, "Accept": "application/json"},
            params={
                "ipAddress": ip,
                "maxAgeInDays": 90,
                "verbose": True,
            },
            timeout=_TIMEOUT,
        )
        resp.raise_for_status()
        data: Dict[str, Any] = resp.json().get("data", {})
        score: int = data.get("abuseConfidenceScore", 0)
        return {
            "ip": ip,
            "score": score,
            "country": data.get("countryCode", "??"),
            "is_malicious": score >= 50,
            "domain": data.get("domain", ""),
            "total_reports": data.get("totalReports", 0),
            "isp": data.get("isp", ""),
            "usage_type": data.get("usageType", ""),
            "error": None,
        }
    except requests.Timeout:
        logger.error("AbuseIPDB request timed out for IP %s", ip)
        return {**_mock_result(ip), "error": "Timeout"}
    except requests.HTTPError as exc:
        logger.error("AbuseIPDB HTTP error for %s: %s", ip, exc)
        return {**_mock_result(ip), "error": str(exc)}
    except Exception as exc:
        logger.exception("Unexpected error querying AbuseIPDB for %s", ip)
        return {**_mock_result(ip), "error": str(exc)}
def _mock_result(ip: str) -> Dict[str, Any]:
    """Return a safe zero-score result when the API is unavailable."""
    return {
        "ip": ip,
        "score": 0,
        "country": "??",
        "is_malicious": False,
        "domain": "",
        "total_reports": 0,
        "isp": "",
        "usage_type": "",
        "error": "API key missing or request failed",
    }
