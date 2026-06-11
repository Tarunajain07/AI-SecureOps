"""
Geo-IP location lookup module.
Attempts to use the MaxMind GeoLite2-City offline database first.
Falls back to the free ip-api.com REST endpoint when the database
file is not present (requires no API key; limit: 45 req/min).
Usage:
    from threat_intel.geoip import lookup, enrich_dataframe
    result  = lookup("8.8.8.8")
    full_df = enrich_dataframe(packet_df)
"""
import logging
import os
from functools import lru_cache
from typing import Any, Dict, Optional
import requests
import pandas as pd
logger = logging.getLogger(__name__)
_MMDB_PATH = os.getenv("GEOIP_DB_PATH", "data/GeoLite2-City.mmdb")
_IPAPI_URL = "http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,lat,lon,isp,org,as"
_TIMEOUT = 5  # seconds
_reader = None  # lazy-loaded geoip2 reader
def _get_reader():
    """Lazily initialise the MaxMind database reader."""
    global _reader
    if _reader is not None:
        return _reader
    try:
        import geoip2.database  # optional dependency
        if os.path.exists(_MMDB_PATH):
            _reader = geoip2.database.Reader(_MMDB_PATH)
            logger.info("MaxMind GeoLite2 database loaded from %s", _MMDB_PATH)
    except ImportError:
        logger.warning("geoip2 library not installed; using ip-api.com fallback.")
    return _reader
def _lookup_maxmind(ip: str) -> Optional[Dict[str, Any]]:
    """Attempt offline MaxMind lookup."""
    reader = _get_reader()
    if reader is None:
        return None
    try:
        resp = reader.city(ip)
        return {
            "lat": resp.location.latitude,
            "lon": resp.location.longitude,
            "city": resp.city.name or "",
            "country": resp.country.name or "??",
            "country_code": resp.country.iso_code or "??",
            "isp": "",
            "source": "maxmind",
        }
    except Exception:
        return None
def _lookup_ipapi(ip: str) -> Dict[str, Any]:
    """Online ip-api.com fallback (free, no key required)."""
    try:
        resp = requests.get(_IPAPI_URL.format(ip=ip), timeout=_TIMEOUT)
        data = resp.json()
        if data.get("status") != "success":
            return _empty_result(ip)
        return {
            "lat": data.get("lat"),
            "lon": data.get("lon"),
            "city": data.get("city", ""),
            "country": data.get("country", "??"),
            "country_code": data.get("countryCode", "??"),
            "isp": data.get("isp", ""),
            "source": "ip-api",
        }
    except Exception as exc:
        logger.error("ip-api lookup failed for %s: %s", ip, exc)
        return _empty_result(ip)
def _empty_result(ip: str) -> Dict[str, Any]:
    return {
        "lat": None, "lon": None,
        "city": None, "country": "??",
        "country_code": "??", "isp": "",
        "source": "none",
    }
@lru_cache(maxsize=512)
def lookup(ip: str) -> Dict[str, Any]:
    """Return Geo-IP data for an IP address.
    Uses MaxMind offline DB if available; otherwise falls back to ip-api.com.
    Parameters
    ----------
    ip : str
        IPv4 address to geolocate.
    Returns
    -------
    dict with keys: lat, lon, city, country, country_code, isp, source.
    """
    result = _lookup_maxmind(ip)
    if result is None:
        result = _lookup_ipapi(ip)
    return result
def enrich_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Add lat/lon/city/country columns to a packet DataFrame.
    Parameters
    ----------
    df : pd.DataFrame
        Must contain a ``source_ip`` column.
    Returns
    -------
    pd.DataFrame
        Original df with new columns: lat, lon, city, country, country_code.
    """
    if "source_ip" not in df.columns:
        logger.warning("DataFrame has no 'source_ip' column — skipping geo enrichment.")
        return df
    unique_ips = df["source_ip"].dropna().unique()
    geo_map: Dict[str, Dict[str, Any]] = {ip: lookup(ip) for ip in unique_ips}
    df = df.copy()
    for col in ("lat", "lon", "city", "country", "country_code"):
        df[col] = df["source_ip"].map(lambda ip: geo_map.get(ip, {}).get(col))
    return df
