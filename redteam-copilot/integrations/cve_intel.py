"""
CVE Intelligence Feed
──────────────────────
Cross-references discovered software versions against live CVE databases:
  • NVD API v2  (free, no key required — 5 req/30s unauthenticated)
  • Vulners API (optional key — faster, richer data)

Local SQLite cache prevents redundant API calls (TTL: 24 hours).
The AI receives pre-loaded CVE context for every discovered service.

Usage:
    intel = CVEIntel()
    results = intel.lookup_service("Apache", "2.4.49")
    context = intel.build_ai_context(nmap_output)   # auto-parses versions
"""

from __future__ import annotations

import re
import json
import time
import sqlite3
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import httpx

from config.settings import CONFIG_DIR


CACHE_PATH = CONFIG_DIR / "cve_cache.db"
CACHE_TTL  = 86400   # 24 hours
NVD_API    = "https://services.nvd.nist.gov/rest/json/cves/2.0"
VULNERS_API = "https://vulners.com/api/v3/search/lucene/"


# ── Data structures ────────────────────────────────────────────────────────────

@dataclass
class CVEEntry:
    cve_id: str
    description: str
    cvss_v3: Optional[float]
    cvss_v2: Optional[float]
    severity: str
    published: str
    references: list[str] = field(default_factory=list)
    cpe: list[str] = field(default_factory=list)
    exploit_available: bool = False
    patch_available: bool = False


@dataclass
class ServiceCVEReport:
    service: str
    version: str
    cves: list[CVEEntry]
    total: int
    critical_count: int
    high_count: int
    top_cvss: Optional[float]
    ai_context: str = ""


# ── Cache ──────────────────────────────────────────────────────────────────────

class CVECache:
    def __init__(self):
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(CACHE_PATH))
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS cache (
                key TEXT PRIMARY KEY,
                data TEXT,
                ts   REAL
            )
        """)
        self._conn.commit()

    def get(self, key: str) -> Optional[dict]:
        row = self._conn.execute(
            "SELECT data, ts FROM cache WHERE key=?", (key,)
        ).fetchone()
        if row and (time.time() - row[1]) < CACHE_TTL:
            try:
                return json.loads(row[0])
            except Exception:
                pass
        return None

    def set(self, key: str, data: dict):
        self._conn.execute(
            "INSERT OR REPLACE INTO cache(key, data, ts) VALUES(?,?,?)",
            (key, json.dumps(data), time.time()),
        )
        self._conn.commit()

    def clear_expired(self):
        self._conn.execute("DELETE FROM cache WHERE ? - ts > ?", (time.time(), CACHE_TTL))
        self._conn.commit()


# ── Main Intel class ───────────────────────────────────────────────────────────

class CVEIntel:

    def __init__(self, vulners_api_key: str = "", nvd_api_key: str = ""):
        self.vulners_key = vulners_api_key
        self.nvd_key = nvd_api_key
        self._cache = CVECache()
        self._http = httpx.Client(timeout=20, follow_redirects=True)

    # ── Public API ──────────────────────────────────────────────────────────────

    def lookup_service(self, service: str, version: str, max_results: int = 10) -> ServiceCVEReport:
        """
        Find CVEs for a specific service and version.
        E.g. lookup_service("Apache httpd", "2.4.49")
        """
        key = hashlib.md5(f"{service}:{version}".lower().encode()).hexdigest()
        cached = self._cache.get(key)

        if cached:
            cves = [CVEEntry(**c) for c in cached["cves"]]
        else:
            cves = self._fetch_nvd(service, version, max_results)
            if not cves and self.vulners_key:
                cves = self._fetch_vulners(service, version, max_results)
            self._cache.set(key, {"cves": [vars(c) for c in cves]})

        critical = sum(1 for c in cves if c.severity.lower() == "critical")
        high     = sum(1 for c in cves if c.severity.lower() == "high")
        top_cvss = max((c.cvss_v3 or c.cvss_v2 or 0.0 for c in cves), default=None)

        return ServiceCVEReport(
            service=service,
            version=version,
            cves=cves,
            total=len(cves),
            critical_count=critical,
            high_count=high,
            top_cvss=top_cvss,
        )

    def lookup_cve(self, cve_id: str) -> Optional[CVEEntry]:
        """Fetch details for a specific CVE ID."""
        key = f"cve:{cve_id.upper()}"
        cached = self._cache.get(key)
        if cached:
            return CVEEntry(**cached)

        try:
            r = self._http.get(NVD_API, params={"cveId": cve_id.upper()},
                               headers=self._nvd_headers())
            r.raise_for_status()
            vulns = r.json().get("vulnerabilities", [])
            if vulns:
                entry = self._parse_nvd_entry(vulns[0])
                self._cache.set(key, vars(entry))
                return entry
        except Exception:
            pass
        return None

    def enrich_findings(self, findings: list, console=None) -> int:
        """
        For each finding that has a CVE but no cvss_score, fetch and fill it.
        Returns count enriched.
        """
        enriched = 0
        for f in findings:
            if f.cve and f.cvss_score is None:
                entry = self.lookup_cve(f.cve)
                if entry:
                    f.cvss_score = entry.cvss_v3 or entry.cvss_v2
                    if not f.description or len(f.description) < 20:
                        f.description = entry.description[:300]
                    enriched += 1
                    if console:
                        console.print(
                            f"  [cyan]CVE[/cyan] {f.cve} → "
                            f"CVSS {entry.cvss_v3 or entry.cvss_v2} [{entry.severity}]"
                        )
        return enriched

    def parse_nmap_and_enrich(self, nmap_output: str, console=None) -> list[ServiceCVEReport]:
        """
        Parse nmap -sV output, extract service versions, look up CVEs for each.
        Returns list of ServiceCVEReport for services with known CVEs.
        """
        services = self._parse_nmap_services(nmap_output)
        reports = []
        for svc, ver in services:
            if ver:
                report = self.lookup_service(svc, ver, max_results=5)
                if report.total > 0:
                    reports.append(report)
                    if console:
                        console.print(
                            f"  [red]CVE[/red] {svc} {ver} → "
                            f"[bold]{report.total}[/bold] CVEs  "
                            f"(Critical: {report.critical_count}, High: {report.high_count})"
                        )
        return reports

    def build_ai_context(self, nmap_output: str) -> str:
        """
        Parse nmap output and return a formatted CVE context string for the AI.
        """
        services = self._parse_nmap_services(nmap_output)
        lines = []
        for svc, ver in services[:12]:
            if not ver:
                continue
            report = self.lookup_service(svc, ver, max_results=3)
            if report.total == 0:
                continue
            lines.append(f"\n{svc} {ver} — {report.total} known CVEs:")
            for cve in report.cves[:3]:
                lines.append(
                    f"  {cve.cve_id} [{cve.severity}] CVSS:{cve.cvss_v3 or cve.cvss_v2 or '?'} "
                    f"{'⚡EXPLOIT' if cve.exploit_available else ''} — {cve.description[:100]}"
                )
        return "\n".join(lines) if lines else "No CVE matches found for detected services."

    # ── NVD fetcher ─────────────────────────────────────────────────────────────

    def _fetch_nvd(self, service: str, version: str, max_results: int) -> list[CVEEntry]:
        query = f"{service} {version}"
        params = {
            "keywordSearch": query,
            "resultsPerPage": min(max_results, 20),
        }
        headers = self._nvd_headers()
        try:
            time.sleep(0.6)   # NVD rate limit: 5 req/30s without key
            r = self._http.get(NVD_API, params=params, headers=headers)
            r.raise_for_status()
            return [self._parse_nvd_entry(v) for v in r.json().get("vulnerabilities", [])]
        except Exception:
            return []

    def _nvd_headers(self) -> dict:
        h = {"Accept": "application/json"}
        if self.nvd_key:
            h["apiKey"] = self.nvd_key
        return h

    def _parse_nvd_entry(self, vuln: dict) -> CVEEntry:
        cve_data = vuln.get("cve", {})
        cve_id   = cve_data.get("id", "")

        # Description
        desc_list = cve_data.get("descriptions", [])
        description = next(
            (d["value"] for d in desc_list if d.get("lang") == "en"), ""
        )

        # CVSS scores
        metrics = cve_data.get("metrics", {})
        cvss_v3 = cvss_v2 = None
        severity = "unknown"

        if "cvssMetricV31" in metrics:
            m = metrics["cvssMetricV31"][0]["cvssData"]
            cvss_v3  = m.get("baseScore")
            severity = m.get("baseSeverity", "").lower()
        elif "cvssMetricV30" in metrics:
            m = metrics["cvssMetricV30"][0]["cvssData"]
            cvss_v3  = m.get("baseScore")
            severity = m.get("baseSeverity", "").lower()

        if "cvssMetricV2" in metrics:
            m = metrics["cvssMetricV2"][0]["cvssData"]
            cvss_v2 = m.get("baseScore")
            if severity == "unknown":
                score = cvss_v2 or 0
                severity = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"

        # References
        refs = [r.get("url", "") for r in cve_data.get("references", [])[:5]]

        # Exploit / patch detection
        exploit_available = any(
            "exploit" in r.get("tags", []) or "exploit-db" in r.get("url", "").lower()
            for r in cve_data.get("references", [])
        )
        patch_available = any(
            "patch" in r.get("tags", []) or "vendor-advisory" in r.get("tags", [])
            for r in cve_data.get("references", [])
        )

        published = cve_data.get("published", "")[:10]

        return CVEEntry(
            cve_id=cve_id,
            description=description[:500],
            cvss_v3=cvss_v3,
            cvss_v2=cvss_v2,
            severity=severity,
            published=published,
            references=refs,
            exploit_available=exploit_available,
            patch_available=patch_available,
        )

    # ── Vulners fetcher ─────────────────────────────────────────────────────────

    def _fetch_vulners(self, service: str, version: str, max_results: int) -> list[CVEEntry]:
        if not self.vulners_key:
            return []
        query = f"{service} {version}"
        try:
            r = self._http.post(
                VULNERS_API,
                json={"query": query, "size": max_results, "apiKey": self.vulners_key},
                headers={"Content-Type": "application/json"},
            )
            r.raise_for_status()
            data = r.json()
            entries = []
            for item in data.get("data", {}).get("search", []):
                src = item.get("_source", {})
                cvss = src.get("cvss", {})
                score = cvss.get("score", 0.0)
                severity = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
                entries.append(CVEEntry(
                    cve_id=src.get("id", ""),
                    description=src.get("description", "")[:400],
                    cvss_v3=float(score),
                    cvss_v2=None,
                    severity=severity,
                    published=src.get("published", "")[:10],
                    exploit_available=src.get("type", "") == "exploit",
                ))
            return entries
        except Exception:
            return []

    # ── Nmap parser ─────────────────────────────────────────────────────────────

    def _parse_nmap_services(self, nmap_output: str) -> list[tuple[str, str]]:
        """Extract (service_name, version) pairs from nmap -sV output."""
        services = []
        for line in nmap_output.splitlines():
            if "/tcp" not in line and "/udp" not in line:
                continue
            if "open" not in line:
                continue
            # e.g. "80/tcp  open  http    Apache httpd 2.4.49 ((Unix))"
            m = re.match(
                r"\d+/\w+\s+open\s+\S+\s+(.*)", line.strip()
            )
            if not m:
                continue
            service_info = m.group(1).strip()
            # Split into service name and version
            ver_match = re.search(r"(\d+[\d.]+[^\s]*)", service_info)
            version = ver_match.group(1) if ver_match else ""
            # Clean service name
            svc = re.split(r"\d", service_info)[0].strip()
            if svc:
                services.append((svc, version))
        return services

    def close(self):
        self._http.close()
        self._cache.clear_expired()
