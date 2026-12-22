# ADR 0004: Enrichment from an intel file plus optional AbuseIPDB; simulated intel for the lab

- Status: accepted
- Date: 2026-12-22
- Phase: 3

## Context

The scorer needs to know who is behind an IP: reputation, Tor, hosting
network or home ISP, shared NAT. The design named AbuseIPDB, MaxMind
GeoLite2 and the Tor exit list.

Two facts shaped the decision:

1. Every lab IP is a private address. No public reputation service knows
   anything about `172.30.0.5`, so live enrichment would score the lab as if
   reputation did not exist, and the enrichment code would never be exercised
   end to end.
2. Bulwark should run with no accounts or API keys, and work offline.

## Decision

Enrichment answers from four sources, in order, each optional:

1. **Allowlist** (`BULWARK_ALLOWLIST`): never blocked, checked first.
2. **Intel file** (`INTEL_FILE`, YAML, CIDR to facts, most specific wins):
   the offline source of truth. It also covers private ranges, so it can
   describe office NATs, VPNs and partners.
3. **AbuseIPDB**, only if `ABUSEIPDB_API_KEY` is set, for public IPs only,
   cached 24 h in Redis. Its `usageType` and `isTor` fields also answer
   "hosting?" and "Tor?", so GeoLite2 is not needed for v1.
4. **Tor exit list** file (`TOR_EXIT_LIST`), if present.

A failed lookup never stops scoring: it only means fewer points, and each
decision records which sources answered.

For the lab, `lab/intel/lab-intel.yaml` gives the two client networks
**simulated** profiles: attackers sit on a "VPS provider" network with abuse
confidence 85, and normal users sit on a separate "office" network
(172.33.0.0/24) marked as a residential ISP behind a shared NAT. ASNs come
from the documentation range (RFC 5398) and the names are invented.

## Consequences

- The full scoring path runs in the lab and in CI with no keys: S1, S4 and
  S5 are blocked 0.5 to 2.3 s after the first attempt, and office users get
  no decision.
- The lab's reputation numbers are made up by design and labelled as such.
  Phase 6 reports must say so.
- Real deployments replace the lab intel file with their own and can add an
  AbuseIPDB key (free tier: 1,000 checks a day, which the 24 h cache keeps
  well within).
