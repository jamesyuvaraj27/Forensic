from wmforensics.cli import main

ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_hash_single_file(tmp_path, capsys):
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    assert main(["hash", str(f)]) == 0
    assert ABC in capsys.readouterr().out


def test_hash_missing_path(tmp_path, capsys):
    assert main(["hash", str(tmp_path / "nope")]) == 2
    assert "not found" in capsys.readouterr().err


def test_hash_dir_then_verify_ok_and_fail(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_bytes(b"abc")
    mf = tmp_path / "m.json"
    assert main(["hash", str(src), "-o", str(mf)]) == 0
    assert "hashed 1 files" in capsys.readouterr().out

    assert main(["verify", str(mf)]) == 0
    assert "OK: integrity verified" in capsys.readouterr().out

    (src / "a.txt").write_bytes(b"abd")
    assert main(["verify", str(mf)]) == 1
    out = capsys.readouterr().out
    assert "MODIFIED: a.txt" in out and "FAIL" in out


def test_hash_dir_reports_skipped(tmp_path, capsys, monkeypatch):
    import wmforensics.core.hashing as h

    (tmp_path / "a.txt").write_bytes(b"abc")
    monkeypatch.setattr(h, "sha256_file", lambda *a, **k: (_ for _ in ()).throw(PermissionError()))
    assert main(["hash", str(tmp_path)]) == 0
    assert "skipped 1 entries" in capsys.readouterr().out
