"""VirusTotal v3 lookups with conservative indicator handling and SQLite TTL cache."""
import ipaddress
import json
import os
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parents[2] / ".env")
except ImportError:  # environment variables can also be supplied directly
    pass


class VirusTotalError(RuntimeError):
    """A VirusTotal lookup could not be completed reliably."""


class IntelligenceCache:
    def __init__(self, path="data/cache/virustotal.sqlite3", ttl_seconds=86400):
        self.path, self.ttl_seconds = path, ttl_seconds
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS vt_cache (kind TEXT NOT NULL, value TEXT NOT NULL, result TEXT NOT NULL, retrieved REAL NOT NULL, PRIMARY KEY(kind,value))")

    def get(self, kind, value):
        with sqlite3.connect(self.path) as db:
            row = db.execute("SELECT result,retrieved FROM vt_cache WHERE kind=? AND value=?", (kind, value)).fetchone()
        if not row:
            return None
        if time.time() - row[1] > self.ttl_seconds:
            with sqlite3.connect(self.path) as db:
                db.execute("DELETE FROM vt_cache WHERE kind=? AND value=?", (kind, value))
            return None
        result = json.loads(row[0]); result["cache_status"] = "hit"
        return result

    def put(self, kind, value, result):
        cached = dict(result); cached.pop("cache_status", None)
        with sqlite3.connect(self.path) as db:
            db.execute("INSERT OR REPLACE INTO vt_cache VALUES (?,?,?,?)", (kind, value, json.dumps(cached), time.time()))


def normalize_indicator(kind, value):
    value = str(value or "").strip()
    if kind == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        if not address.is_global:
            return None
        return str(address)
    if kind == "domain":
        try:
            value = value.rstrip(".").lower().encode("idna").decode("ascii")
        except UnicodeError:
            return None
        if len(value) > 253 or not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value):
            return None
        if value.endswith((".test", ".example", ".invalid", ".localhost", ".local", ".internal", ".lan", ".home", ".corp", ".onion")):
            return None
        return value
    raise ValueError("Indicator type must be 'ip' or 'domain'")


class VirusTotalClient:
    def __init__(self, api_key=None, cache=None, timeout=8, retries=2, session=None):
        self.api_key = api_key if api_key is not None else os.getenv("VIRUSTOTAL_API_KEY")
        self.cache = cache or IntelligenceCache()
        self.timeout, self.retries, self.session = timeout, max(0, retries), session or requests.Session()

    def lookup(self, kind, indicator, mode="offline"):
        if mode not in {"offline", "online"}:
            raise ValueError("Intelligence mode must be 'offline' or 'online'")
        normalized = normalize_indicator(kind, indicator)
        if not normalized:
            return {"status": "unknown", "source": "virustotal", "cache_status": "not_applicable", "reason": "Indicator is private, reserved, synthetic, or invalid"}
        cached = self.cache.get(kind, normalized)
        if cached:
            return cached
        if mode == "offline":
            return {"status": "unknown", "source": "virustotal", "cache_status": "miss", "reason": "Offline mode; no cached result"}
        if not self.api_key:
            return {"status": "unavailable", "source": "virustotal", "cache_status": "miss", "reason": "VIRUSTOTAL_API_KEY is not configured"}
        path = "ip_addresses" if kind == "ip" else "domains"
        url = f"https://www.virustotal.com/api/v3/{path}/{normalized}"
        for attempt in range(self.retries + 1):
            try:
                response = self.session.get(url, headers={"x-apikey": self.api_key}, timeout=self.timeout)
                if response.status_code == 429:
                    if attempt < self.retries:
                        time.sleep(min(2 ** attempt, 4)); continue
                    return {"status": "unavailable", "source": "virustotal", "cache_status": "miss", "reason": "Rate limited"}
                if response.status_code in (401, 403):
                    return {"status": "unavailable", "source": "virustotal", "cache_status": "miss", "reason": "VirusTotal rejected the API key"}
                response.raise_for_status()
                body = response.json()
                stats = body["data"]["attributes"]["last_analysis_stats"]
                malicious, suspicious = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
                status = "malicious" if malicious else "suspicious" if suspicious else "benign"
                result = {"status": status, "source": "virustotal", "cache_status": "miss", "malicious": malicious, "suspicious": suspicious,
                          "harmless": int(stats.get("harmless", 0)), "retrieved_at": datetime.now(timezone.utc).isoformat()}
                self.cache.put(kind, normalized, result)
                return result
            except (requests.RequestException, ValueError, KeyError, TypeError) as error:
                if attempt < self.retries and isinstance(error, requests.RequestException):
                    time.sleep(min(2 ** attempt, 4)); continue
                return {"status": "unavailable", "source": "virustotal", "cache_status": "miss", "reason": type(error).__name__}
        return {"status": "unavailable", "source": "virustotal", "cache_status": "miss", "reason": "Retry limit reached"}
