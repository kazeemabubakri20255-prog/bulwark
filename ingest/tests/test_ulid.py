from bulwark_ingest.ulid import new_ulid


def test_shape():
    u = new_ulid()
    assert len(u) == 26
    assert set(u) <= set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")


def test_monotonic_within_same_millisecond():
    ids = [new_ulid(now_ms=1_800_000_000_000) for _ in range(1000)]
    assert ids == sorted(ids)
    assert len(set(ids)) == 1000


def test_sorts_by_time():
    assert new_ulid(now_ms=1_000) < new_ulid(now_ms=2_000)
