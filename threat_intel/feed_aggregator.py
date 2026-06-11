"""
Threat Intelligence Feed Aggregator.
Merges results from AbuseIPDB and VirusTotal into a single
enrichment dictionary per IP.  Results are cached in memory for
the duration of the process to avoid duplicate API calls.
Usage:
    from threat_intel.feed_aggregator import enrich_ip, enrich_dataframe
    result  = enrich_ip("185.220.101.45")
    full_df = enrich_dataframe(packet_df)
"""
import logging
from functools import lru_cache
from typing import Any, Dict
import pandas as pd
from threat_intel.abuseipdb import check_ip as abuse_check
from threat_intel.virustotal import check_ip as vt_check
logger = logging.getLogger(__name__)
@lru_cache(maxsize=512)
def enrich_ip(ip: str) -> Dict[str, Any]:
    """Enrich a single IP with AbuseIPDB + VirusTotal data.
    Results are LRU-cached so each unique IP is only looked up
    once per application session.
    Parameters
    ----------
    ip : str
        IPv4 address to enrich.
    Returns
    -------
    dict with keys:
        ip, abuse_score, vt_malicious, vt_suspicious, country,
        isp, as_owner, is_threat, error.
    """
    logger.debug("Enriching IP: %s", ip)
    abuse = abuse_check(ip)
    vt = vt_check(ip)
    abuse_score: int = abuse.get("score", 0)
    vt_mal: int = vt.get("malicious_votes", 0)
    return {
        "ip": ip,
        "abuse_score": abuse_score,
        "vt_malicious": vt_mal,
        "vt_suspicious": vt.get("suspicious_votes", 0),
        "country": abuse.get("country") or vt.get("country", "??"),
        "isp": abuse.get("isp", ""),
        "as_owner": vt.get("as_owner", ""),
        "total_reports": abuse.get("total_reports", 0),
        "is_threat": abuse_score >= 50 or vt_mal > 0,
        "error": abuse.get("error") or vt.get("error"),
    }
def enrich_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Add threat-intel columns to a packet DataFrame in-place.
    Looks up unique source IPs only; reuses cached results for
    any repeated addresses in the same session.
    Parameters
    ----------
    df : pd.DataFrame
        Must contain a ``source_ip`` column.
    Returns
    -------
    pd.DataFrame
        Original df with new columns:
        abuse_score, vt_malicious, country, isp, is_threat.
    """
    if "source_ip" not in df.columns:
        logger.warning("DataFrame has no 'source_ip' column — skipping enrichment.")
        return df
    unique_ips = df["source_ip"].dropna().unique()
    intel: Dict[str, Dict[str, Any]] = {}
    for ip in unique_ips:
        try:
            intel[ip] = enrich_ip(ip)
        except Exception as exc:
            logger.error("Failed to enrich IP %s: %s", ip, exc)
            intel[ip] = {
                "abuse_score": 0, "vt_malicious": 0,
                "country": "??", "isp": "", "is_threat": False,
            }
    df = df.copy()
    df["abuse_score"] = df["source_ip"].map(lambda ip: intel.get(ip, {}).get("abuse_score", 0))
    df["vt_malicious"] = df["source_ip"].map(lambda ip: intel.get(ip, {}).get("vt_malicious", 0))
    df["country"] = df["source_ip"].map(lambda ip: intel.get(ip, {}).get("country", "??"))
    df["isp"] = df["source_ip"].map(lambda ip: intel.get(ip, {}).get("isp", ""))
    df["is_threat"] = df["source_ip"].map(lambda ip: intel.get(ip, {}).get("is_threat", False))
    return df