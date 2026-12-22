"""Who is behind an IP? Answers from (in order):

1. the allowlist (never block these),
2. a local intel file (offline; CIDR -> reputation, ASN, hosting, NAT),
3. AbuseIPDB, only if ABUSEIPDB_API_KEY is set (cached 24 h in Redis),
4. a Tor exit list file, if present.

Missing sources are skipped, never fatal: a lookup that fails just means
fewer points, and the reason list shows which sources answered.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import time
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

log = logging.getLogger("bulwark.scorer")


@dataclass
class IpIntel:
    ip: str
    scope: str = "public"  # public | private | allowlisted
    abuse_confidence: int | None = None
    is_tor: bool = False
    hosting: bool = False
    shared_nat: bool = False
    asn: int | None = None
    as_org: str | None = None
    country: str | None = None
    label: str | None = None
    sources: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v not in (None, [], False) or k in ("ip", "scope")}


def _net(cidr: str):
    return ipaddress.ip_network(cidr, strict=False)


class Allowlist:
    def __init__(self, cidrs: list[str]) -> None:
        self.nets = [_net(c) for c in cidrs]

    def __contains__(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr in n for n in self.nets)


class IntelFile:
    """CIDR-keyed facts. The most specific matching entry wins."""

    def __init__(self, entries: list[dict]) -> None:
        self.entries = sorted(
            ((_net(e["cidr"]), e) for e in entries), key=lambda pair: pair[0].prefixlen, reverse=True
        )

    @classmethod
    def load(cls, path: str | Path | None) -> "IntelFile":
        if not path or not Path(path).exists():
            return cls([])
        data = yaml.safe_load(Path(path).read_text()) or {}
        return cls(data.get("entries", []))

    def apply(self, intel: IpIntel) -> None:
        addr = ipaddress.ip_address(intel.ip)
        for net, e in self.entries:
            if addr.version == net.version and addr in net:
                intel.abuse_confidence = e.get("abuse_confidence", intel.abuse_confidence)
                intel.hosting = bool(e.get("hosting", intel.hosting))
                intel.shared_nat = bool(e.get("shared_nat", intel.shared_nat))
                intel.is_tor = bool(e.get("tor", intel.is_tor))
                intel.asn = e.get("asn", intel.asn)
                intel.as_org = e.get("as_org", intel.as_org)
                intel.country = e.get("country", intel.country)
                intel.label = e.get("label", intel.label)
                intel.sources.append("intel-file")
                return


class TorExitList:
    def __init__(self, ips: set[str]) -> None:
        self.ips = ips

    @classmethod
    def load(cls, path: str | Path | None) -> "TorExitList":
        if not path or not Path(path).exists():
            return cls(set())
        lines = Path(path).read_text().split()
        return cls({line.strip() for line in lines if line.strip() and not line.startswith("#")})

    def apply(self, intel: IpIntel) -> None:
        if intel.ip in self.ips:
            intel.is_tor = True
            intel.sources.append("tor-exit-list")


class AbuseIPDB:
    """https://www.abuseipdb.com/ (free tier: 1,000 checks/day). Cached 24 h."""

    URL = "https://api.abuseipdb.com/api/v2/check"
    HOSTING_TYPES = ("Data Center", "Web Hosting", "Transit")

    def __init__(self, api_key: str, cache=None, timeout_s: float = 3.0, fetch=None) -> None:
        self.api_key = api_key
        self.cache = cache  # a redis client, or None
        self.timeout_s = timeout_s
        self._fetch = fetch or self._http

    def _http(self, ip: str) -> dict:
        query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
        req = urllib.request.Request(
            f"{self.URL}?{query}", headers={"Key": self.api_key, "Accept": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            return json.loads(resp.read())["data"]

    def apply(self, intel: IpIntel) -> None:
        cache_key = f"bulwark:intel:abuseipdb:{intel.ip}"
        data = None
        if self.cache is not None:
            cached = self.cache.get(cache_key)
            if cached:
                data = json.loads(cached)
        if data is None:
            try:
                data = self._fetch(intel.ip)
            except Exception as exc:  # network, quota, bad key: score without it
                log.warning("AbuseIPDB lookup failed for %s: %s", intel.ip, exc)
                return
            if self.cache is not None:
                self.cache.set(cache_key, json.dumps(data), ex=24 * 3600)
        intel.abuse_confidence = int(data.get("abuseConfidenceScore", 0))
        intel.is_tor = intel.is_tor or bool(data.get("isTor"))
        usage = data.get("usageType") or ""
        intel.hosting = intel.hosting or any(t in usage for t in self.HOSTING_TYPES)
        intel.country = data.get("countryCode") or intel.country
        intel.as_org = data.get("isp") or intel.as_org
        intel.sources.append("abuseipdb")


class Enricher:
    def __init__(self, allowlist: Allowlist, intel_file: IntelFile, abuseipdb: AbuseIPDB | None = None,
                 tor: TorExitList | None = None) -> None:
        self.allowlist = allowlist
        self.intel_file = intel_file
        self.abuseipdb = abuseipdb
        self.tor = tor or TorExitList(set())
        self._memo: dict[str, tuple[float, IpIntel]] = {}
        self.memo_ttl_s = 3600.0

    def enrich(self, ip: str) -> IpIntel:
        hit = self._memo.get(ip)
        if hit and time.monotonic() - hit[0] < self.memo_ttl_s:
            return hit[1]
        intel = IpIntel(ip=ip)
        addr = ipaddress.ip_address(ip)
        if ip in self.allowlist:
            intel.scope = "allowlisted"
            intel.sources.append("allowlist")
        elif not addr.is_global:
            intel.scope = "private"
        # The intel file covers private ranges too (labs, office NATs, VPNs).
        self.intel_file.apply(intel)
        if intel.scope == "public":
            if self.abuseipdb is not None:
                self.abuseipdb.apply(intel)
            self.tor.apply(intel)
        if len(self._memo) > 10_000:
            self._memo.clear()
        self._memo[ip] = (time.monotonic(), intel)
        return intel
