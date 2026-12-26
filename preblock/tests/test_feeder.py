import json

from bulwark_preblock import feeder
from bulwark_preblock.feeder import Candidate, Config


def cfg(**kw):
    base = dict(
        enabled=True,
        min_confidence=95,
        hosting_only=True,
        max_per_run=20,
        signing_key=b"k",
        allowlist=feeder.parse_prefixes("10.0.0.0/8"),
    )
    base.update(kw)
    return Config(**base)


def test_select_filters_by_confidence_and_hosting():
    cands = [
        Candidate("1.1.1.1", 97, True, "feed-file"),
        Candidate("2.2.2.2", 80, True, "feed-file"),
        Candidate("3.3.3.3", 99, False, "feed-file"),
    ]
    chosen = [c.ip for c in feeder.select(cands, cfg(), set())]
    assert chosen == ["1.1.1.1"]


def test_select_skips_allowlisted_active_and_dupes():
    cands = [
        Candidate("10.1.2.3", 99, True, "feed-file"),
        Candidate("9.9.9.9", 99, True, "feed-file"),
        Candidate("9.9.9.9", 99, True, "feed-file"),
        Candidate("8.8.8.8", 99, True, "feed-file"),
    ]
    chosen = [c.ip for c in feeder.select(cands, cfg(), {"8.8.8.8"})]
    assert chosen == ["9.9.9.9"]


def test_select_respects_cap():
    cands = [Candidate(f"4.4.4.{i}", 99, True, "feed-file") for i in range(10)]
    assert len(feeder.select(cands, cfg(max_per_run=3), set())) == 3


def test_hosting_only_off_allows_unknown_hosting():
    cands = [Candidate("7.7.7.7", 99, None, "abuseipdb")]
    assert feeder.select(cands, cfg(hosting_only=False), set())
    assert not feeder.select(cands, cfg(hosting_only=True), set())


def test_build_decision_is_a_signed_block_without_evidence():
    c = Candidate("6.6.6.6", 96, True, "feed-file")
    d = feeder.build_decision(c)
    assert d["verdict"] == "block"
    assert d["evidence_last_seen"] == ""
    assert {"type": "block_ip", "target": "6.6.6.6"} in d["actions"]
    payload = json.dumps(d, separators=(",", ":"))
    assert feeder.sign(b"k", payload) == feeder.sign(b"k", payload)


def test_read_feed_file(tmp_path):
    f = tmp_path / "feed.yaml"
    f.write_text("entries:\n  - ip: 5.5.5.5\n    confidence: 98\n    hosting: true\n")
    cands = feeder.read_feed_file(str(f))
    assert cands[0].ip == "5.5.5.5" and cands[0].confidence == 98 and cands[0].hosting is True
