from leveldb_fixture import LogWriter

from wmforensics.core.models import RecordState
from wmforensics.parsers.leveldb_versions import (
    VersionState,
    classify_raw,
    classify_versions,
    read_raw_versions,
)

S = VersionState


def _classify(items):
    """items: (key, seq, is_put) tuples → {(key, seq): state}"""
    out = classify_versions(items, key=lambda t: t[0], seq=lambda t: t[1], is_put=lambda t: t[2])
    return {(c.item[0], c.item[1]): c.state for c in out}, out


def test_states_from_sequence_numbers():
    states, ordered = _classify([
        ("a", 1, True), ("a", 5, True),                    # overwritten
        ("b", 2, True), ("b", 6, False),                   # deleted
        ("c", 3, False),                                   # tombstone only
        ("d", 4, True), ("d", 7, False), ("d", 9, True),   # deleted, then re-created
        ("e", 8, True),                                    # untouched
    ])
    assert states == {
        ("a", 1): S.SUPERSEDED, ("a", 5): S.CURRENT,
        ("b", 2): S.DELETED, ("b", 6): S.TOMBSTONE,
        ("c", 3): S.TOMBSTONE,
        ("d", 4): S.DELETED, ("d", 7): S.TOMBSTONE, ("d", 9): S.CURRENT,
        ("e", 8): S.CURRENT,
    }
    assert [c.item[1] for c in ordered] == sorted(c.item[1] for c in ordered)


def test_input_order_does_not_matter():
    forward, _ = _classify([("k", 1, True), ("k", 2, True), ("k", 3, False)])
    backward, _ = _classify([("k", 3, False), ("k", 2, True), ("k", 1, True)])
    assert forward == backward == {("k", 1): S.SUPERSEDED, ("k", 2): S.DELETED, ("k", 3): S.TOMBSTONE}


def test_duplicate_copies_are_counted_not_repeated():
    # the same (key, seq) in a .log and the .ldb it was compacted into
    _, out = _classify([("k", 1, True), ("k", 1, True), ("k", 2, True)])
    assert len(out) == 2
    assert out[0].duplicates == 1 and out[1].duplicates == 0


def test_record_state_mapping():
    assert S.CURRENT.record_state is RecordState.LIVE
    for s in (S.DELETED, S.SUPERSEDED, S.TOMBSTONE):
        assert s.record_state is RecordState.DELETED


def test_read_raw_versions_from_log_file(tmp_path):
    w = LogWriter()
    w.batch(("put", b"k1", b"v1"), ("put", b"k2", b"v2"))
    w.batch(("put", b"k1", b"v1-new"), ("del", b"k2"))
    big = bytes(range(256)) * 300          # 76.8 KB: spans several 32 KiB blocks
    w.batch(("put", b"big", big))
    w.write(tmp_path)

    versions, damage = read_raw_versions(tmp_path)
    assert damage == []
    got = {(v.user_key, v.seq): (v.is_put, v.value, v.file_type) for v in versions}
    assert got[(b"k1", 1)] == (True, b"v1", "log")
    assert got[(b"k2", 4)] == (False, b"", "log")
    assert got[(b"big", 5)][1] == big

    states = {(c.item.user_key, c.item.seq): c.state for c in classify_raw(versions)}
    assert states == {
        (b"k1", 1): S.SUPERSEDED, (b"k2", 2): S.DELETED, (b"k1", 3): S.CURRENT,
        (b"k2", 4): S.TOMBSTONE, (b"big", 5): S.CURRENT,
    }


def test_damage_is_reported_not_silent(tmp_path):
    w = LogWriter()
    w.batch(("put", b"k1", b"v1"))
    w.batch(("put", b"k2", b"x" * 200))
    log = w.write(tmp_path)
    log.write_bytes(log.read_bytes()[:-50])   # cut the last write short

    versions, damage = read_raw_versions(tmp_path)
    assert [v.user_key for v in versions] == [b"k1"]
    assert damage and "incomplete" in damage[0]
