from bulwark_scorer.enrichment import AbuseIPDB, Allowlist, Enricher, IntelFile, TorExitList
from helpers import ROOT


def make(entries=(), allow=(), abuse=None, tor=()):
    return Enricher(Allowlist(list(allow)), IntelFile(list(entries)), abuse, TorExitList(set(tor)))


def test_private_and_public_scope():
    e = make()
    assert e.enrich("10.0.0.5").scope == "private"
    assert e.enrich("8.8.8.8").scope == "public"


def test_allowlist_wins():
    i = make(allow=["198.51.100.0/24"]).enrich("198.51.100.7")
    assert i.scope == "allowlisted"


def test_most_specific_intel_entry_wins():
    e = make(
        entries=[
            {"cidr": "203.0.113.0/24", "abuse_confidence": 10, "label": "wide"},
            {
                "cidr": "203.0.113.128/25",
                "abuse_confidence": 90,
                "hosting": True,
                "label": "narrow",
            },
        ]
    )
    assert e.enrich("203.0.113.200").label == "narrow"
    assert e.enrich("203.0.113.200").abuse_confidence == 90
    assert e.enrich("203.0.113.5").label == "wide"


def test_lab_intel_file_profiles():
    f = IntelFile.load(ROOT / "lab" / "intel" / "lab-intel.yaml")
    e = Enricher(Allowlist([]), f)
    attacker, office = e.enrich("172.30.0.7"), e.enrich("172.33.0.9")
    assert attacker.hosting and attacker.abuse_confidence == 85 and "simulated" in attacker.as_org
    assert office.shared_nat and not office.hosting


class FakeCache(dict):
    def get(self, k):
        return super().get(k)

    def set(self, k, v, ex=None):
        self[k] = v


def test_abuseipdb_parsed_and_cached():
    calls = []

    def fetch(ip):
        calls.append(ip)
        return {
            "abuseConfidenceScore": 97,
            "isTor": False,
            "usageType": "Data Center/Web Hosting/Transit",
            "countryCode": "DE",
            "isp": "Example Hosting GmbH",
        }

    cache = FakeCache()
    e = make(abuse=AbuseIPDB("k", cache=cache, fetch=fetch))
    i = e.enrich("8.8.4.4")
    assert (i.abuse_confidence, i.hosting, i.country) == (97, True, "DE")
    assert "abuseipdb" in i.sources
    # second engine instance, same cache: no second network call
    make(abuse=AbuseIPDB("k", cache=cache, fetch=fetch)).enrich("8.8.4.4")
    assert calls == ["8.8.4.4"]


def test_abuseipdb_failure_scores_without_it():
    def broken(ip):
        raise TimeoutError("no network")

    i = make(abuse=AbuseIPDB("k", fetch=broken)).enrich("8.8.4.4")
    assert i.abuse_confidence is None and "abuseipdb" not in i.sources


def test_abuseipdb_never_asked_about_private_ips():
    def fetch(ip):
        raise AssertionError("should not be called")

    assert make(abuse=AbuseIPDB("k", fetch=fetch)).enrich("192.168.1.10").scope == "private"


def test_tor_exit_list():
    assert make(tor={"185.220.101.1"}).enrich("185.220.101.1").is_tor
