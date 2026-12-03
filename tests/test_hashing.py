import hashlib
import os
import stat

import pytest

from wmforensics.core.hashing import (
    Manifest,
    canonical_json,
    hash_tree,
    sha256_bytes,
    sha256_file,
    verify_manifest,
)

# NIST FIPS 180-2 / well-known SHA-256 test vectors
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
TWO_BLOCK = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
TWO_BLOCK_MSG = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"


@pytest.mark.parametrize("data,expected", [(b"", EMPTY), (b"abc", ABC), (TWO_BLOCK_MSG, TWO_BLOCK)])
def test_sha256_known_answers(tmp_path, data, expected):
    assert sha256_bytes(data) == expected
    f = tmp_path / "v.bin"
    f.write_bytes(data)
    assert sha256_file(f) == expected


def test_streaming_matches_hashlib_across_chunk_boundaries(tmp_path):
    data = os.urandom(3 * 1024 * 1024 + 17)
    f = tmp_path / "big.bin"
    f.write_bytes(data)
    expected = hashlib.sha256(data).hexdigest()
    for chunk in (1, 4096, 1024 * 1024, 10 * 1024 * 1024):
        if chunk == 1:
            continue  # too slow for 3 MiB; covered by small files below
        assert sha256_file(f, chunk_size=chunk) == expected
    small = tmp_path / "s.bin"
    small.write_bytes(b"abc")
    assert sha256_file(small, chunk_size=1) == ABC


def test_hashing_works_on_read_only_file_and_does_not_modify_it(tmp_path):
    f = tmp_path / "evidence.bin"
    f.write_bytes(b"abc")
    os.chmod(f, stat.S_IREAD)
    before = f.stat()
    try:
        assert sha256_file(f) == ABC
        after = f.stat()
        assert (after.st_size, after.st_mtime_ns) == (before.st_size, before.st_mtime_ns)
        assert f.read_bytes() == b"abc"
    finally:
        os.chmod(f, stat.S_IREAD | stat.S_IWRITE)


def test_canonical_json_is_order_independent():
    assert canonical_json({"b": 1, "a": [1, "é"]}) == canonical_json({"a": [1, "é"], "b": 1})
    with pytest.raises(ValueError):
        canonical_json({"x": float("nan")})


def _make_tree(root):
    (root / "sub" / "deeper").mkdir(parents=True)
    (root / "a.txt").write_bytes(b"abc")
    (root / "sub" / "b.bin").write_bytes(b"")
    (root / "sub" / "deeper" / "c.dat").write_bytes(TWO_BLOCK_MSG)


def test_hash_tree_records_relative_posix_paths_sorted(tmp_path):
    _make_tree(tmp_path)
    m = hash_tree(tmp_path)
    assert [f.path for f in m.files] == ["a.txt", "sub/b.bin", "sub/deeper/c.dat"]
    by = m.by_path()
    assert by["a.txt"].sha256 == ABC and by["sub/b.bin"].sha256 == EMPTY
    assert m.file_count == 3 and m.total_bytes == 3 + len(TWO_BLOCK_MSG)


def test_hash_tree_rejects_non_directory(tmp_path):
    f = tmp_path / "x"
    f.write_bytes(b"1")
    with pytest.raises(NotADirectoryError):
        hash_tree(f)


def test_manifest_roundtrip_and_clean_verification(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    _make_tree(src)
    m = hash_tree(src)
    mf = tmp_path / "manifest.json"
    m.save(mf)
    loaded = Manifest.load(mf)
    assert loaded.files == m.files
    result = verify_manifest(loaded)
    assert result.ok and len(result.matched) == 3


def test_verification_detects_modified_missing_and_added(tmp_path):
    _make_tree(tmp_path)
    m = hash_tree(tmp_path)
    (tmp_path / "a.txt").write_bytes(b"abd")            # modified
    (tmp_path / "sub" / "b.bin").unlink()              # missing
    (tmp_path / "new.txt").write_bytes(b"planted")      # added
    r = verify_manifest(m)
    assert not r.ok
    assert r.modified == ["a.txt"]
    assert r.missing == ["sub/b.bin"]
    assert r.added == ["new.txt"]
    assert "modified=1" in r.summary()


def test_verify_against_copied_tree_via_root_override(tmp_path):
    import shutil

    src = tmp_path / "src"
    src.mkdir()
    _make_tree(src)
    m = hash_tree(src)
    copy = tmp_path / "working_copy"
    shutil.copytree(src, copy)
    assert verify_manifest(m, copy).ok


def test_manifest_load_rejects_other_algorithms(tmp_path):
    mf = tmp_path / "m.json"
    mf.write_text('{"root": "x", "created_at_utc": "t", "algorithm": "md5", "files": []}')
    with pytest.raises(ValueError):
        Manifest.load(mf)


def test_unreadable_file_is_skipped_not_fatal(tmp_path, monkeypatch):
    import wmforensics.core.hashing as h

    _make_tree(tmp_path)
    real = h.sha256_file

    def flaky(path, *a, **k):
        if str(path).endswith("a.txt"):
            raise PermissionError("locked by another process")
        return real(path, *a, **k)

    monkeypatch.setattr(h, "sha256_file", flaky)
    m = h.hash_tree(tmp_path)
    assert m.skipped == ["a.txt"] and m.file_count == 2


def test_symlinks_are_recorded_and_not_followed(tmp_path):
    _make_tree(tmp_path)
    outside = tmp_path.parent / f"{tmp_path.name}_outside.txt"
    outside.write_bytes(b"outside evidence root")
    try:
        (tmp_path / "link.txt").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this system")
    m = hash_tree(tmp_path)
    assert "link.txt" in m.skipped
    assert "link.txt" not in m.by_path()
