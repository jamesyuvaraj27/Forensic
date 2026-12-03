"""Static checks of every lab PowerShell script, plus an end-to-end run of the guest
collector against a SYNTHETIC user profile (never the real one) on Windows."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from wmforensics.acquire import ingest_collection
from wmforensics.core.case_db import CaseDB
from wmforensics.core.custody import CustodyLog
from wmforensics.discover import discover_profiles

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "tools" / "lab"
SCRIPTS = sorted(LAB.rglob("*.ps1"))
CATALOG = ROOT / "src" / "wmforensics" / "discover" / "browser_paths.json"
POWERSHELL = shutil.which("powershell.exe") or shutil.which("powershell")

windows_ps = pytest.mark.skipif(
    sys.platform != "win32" or POWERSHELL is None, reason="needs Windows PowerShell"
)


def _ps(*args, timeout=120):
    return subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", *args],
        capture_output=True, text=True, timeout=timeout,
    )


def test_expected_scripts_exist():
    names = {p.name for p in SCRIPTS}
    assert {"New-ForensicLabVM.ps1", "Invoke-Collection.ps1", "Prepare-Guest.ps1", "Collect-Artifacts.ps1"} <= names


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_scripts_are_ascii(script):
    # Windows PowerShell 5.1 misreads non-ASCII in BOM-less UTF-8 files
    script.read_bytes().decode("ascii")


@windows_ps
@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_scripts_parse_without_errors(script):
    cmd = (
        "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile("
        f"'{script}', [ref]$null, [ref]$e); if ($e) {{ $e | ForEach-Object {{ $_.ToString() }}; exit 1 }}"
    )
    r = _ps("-Command", cmd)
    assert r.returncode == 0, r.stdout + r.stderr


def _synthetic_user(root: Path) -> Path:
    """A fake %USERPROFILE% with Chrome (WhatsApp + Telegram origins) and Firefox data."""
    up = root / "FakeUser"
    chrome = up / "AppData" / "Local" / "Google" / "Chrome" / "User Data"
    d = chrome / "Default"
    (d / "IndexedDB" / "https_web.whatsapp.com_0.indexeddb.leveldb").mkdir(parents=True)
    (d / "IndexedDB" / "https_web.whatsapp.com_0.indexeddb.leveldb" / "000003.log").write_bytes(b"synthetic")
    (d / "IndexedDB" / "https_web.telegram.org_0.indexeddb.leveldb").mkdir(parents=True)
    (d / "Preferences").write_text("{}")
    (d / "History").write_bytes(b"synthetic history")
    (chrome / "Local State").write_text("{}")
    (chrome / "Safe Browsing").mkdir()
    (chrome / "Safe Browsing" / "big.bin").write_bytes(b"0" * 1024)   # must be skipped
    ff = up / "AppData" / "Roaming" / "Mozilla" / "Firefox" / "Profiles" / "t1.default-release"
    (ff / "storage" / "default" / "https+++web.telegram.org").mkdir(parents=True)
    (ff / "prefs.js").write_text("// synthetic")
    (up / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Recent").mkdir(parents=True)
    return up


@windows_ps
def test_guest_collector_end_to_end_with_synthetic_profile(tmp_path):
    user = _synthetic_user(tmp_path)
    out_root = tmp_path / "out"
    r = _ps(
        "-File", str(LAB / "guest" / "Collect-Artifacts.ps1"),
        "-RunId", "TEST-01", "-Phase", "T0", "-Browser", "chrome", "-Mode", "normal",
        "-OutRoot", str(out_root), "-CatalogPath", str(CATALOG),
        "-UserProfileRoot", str(user), "-SkipOsArtifacts", "-SkipProcessCheck",
    )
    assert r.returncode == 0, r.stdout + r.stderr
    col = Path(r.stdout.strip().splitlines()[-1])
    assert col == out_root / "TEST-01_T0"

    meta = json.loads((col / "collection.json").read_text(encoding="utf-8"))
    assert meta["run_id"] == "TEST-01" and meta["copied"]["chrome"] < 8 and meta["os_artifacts"] is False
    assert meta["files_skipped"] == 0 and meta["files_hashed"] >= 5, meta["warnings"]
    manifest = json.loads((col / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["skipped"] == [] and len(manifest["files"]) == meta["files_hashed"]
    assert not (col / "browsers" / "chrome" / "Safe Browsing").exists()

    profiles = {(p.browser, p.profile): p for p in discover_profiles(col)}
    assert profiles[("chrome", "Default")].origins == ("whatsapp_web", "telegram_web")
    assert profiles[("firefox", "t1.default-release")].origins == ("telegram_web",)

    db = CaseDB(tmp_path / "case.db", "CASE-TEST")
    custody = CustodyLog(tmp_path / "custody.jsonl")
    try:
        res = ingest_collection(col, db, custody, "pytest")
    finally:
        db.close()
    assert res.verification.ok and res.file_count >= 5
    # the source profile was only read, never modified
    assert (user / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default" / "History").read_bytes() == b"synthetic history"


@windows_ps
def test_guest_collector_refuses_on_host_without_synthetic_profile(tmp_path):
    empty_catalog = tmp_path / "empty.json"
    empty_catalog.write_text(json.dumps({"browsers": [], "chromium_skip_dirs": []}))
    r = _ps(
        "-File", str(LAB / "guest" / "Collect-Artifacts.ps1"),
        "-RunId", "TEST-02", "-Phase", "T0", "-OutRoot", str(tmp_path / "out"),
        "-CatalogPath", str(empty_catalog), "-LabMarker", str(tmp_path / "absent.marker"),
        "-SkipOsArtifacts", "-SkipProcessCheck",
    )
    assert r.returncode == 3, r.stdout + r.stderr
    assert "Refusing" in r.stderr
    assert not (tmp_path / "out").exists()


@windows_ps
def test_guest_collector_refuses_duplicate_phase(tmp_path):
    user = _synthetic_user(tmp_path)
    args = ["-File", str(LAB / "guest" / "Collect-Artifacts.ps1"), "-RunId", "TEST-03", "-Phase", "T0",
            "-OutRoot", str(tmp_path / "out"), "-CatalogPath", str(CATALOG),
            "-UserProfileRoot", str(user), "-SkipOsArtifacts", "-SkipProcessCheck"]
    assert _ps(*args).returncode == 0
    assert _ps(*args).returncode == 5
