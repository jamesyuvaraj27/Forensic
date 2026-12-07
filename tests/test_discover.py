import json

import pytest

from wmforensics.cli import main
from wmforensics.discover import browser_specs, detect_layout, discover_profiles, load_catalog


def _touch(p, data=b"x"):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def _chromium_profile(root, name, apps=()):
    prof = root / name
    _touch(prof / "Preferences", b"{}")
    _touch(prof / "History", b"sqlite")
    (prof / "Local Storage" / "leveldb").mkdir(parents=True)
    idb = prof / "IndexedDB"
    idb.mkdir(parents=True, exist_ok=True)
    origins = load_catalog()["origins"]
    for app in apps:
        (idb / origins[app]["chromium_idb"]).mkdir()
    return prof


def _firefox_profile(root, name, apps=()):
    prof = root / name
    _touch(prof / "prefs.js")
    _touch(prof / "places.sqlite")
    origins = load_catalog()["origins"]
    for app in apps:
        (prof / "storage" / "default" / (origins[app]["gecko_storage"] + "^userContextId=1")).mkdir(parents=True)
    return prof


def test_catalog_is_consistent():
    specs = browser_specs()
    assert {"chrome", "edge", "brave", "firefox", "firefox_cache", "whatsapp_desktop"} <= set(specs)
    for s in specs.values():
        assert s["base"] in ("LOCALAPPDATA", "APPDATA") and s["engine"]
    assert set(load_catalog()["origins"]) == {"whatsapp_web", "telegram_web"}


def test_collection_layout(tmp_path):
    b = tmp_path / "browsers"
    _chromium_profile(b / "chrome", "Default", apps=("whatsapp_web", "telegram_web"))
    _chromium_profile(b / "chrome", "Profile 1")
    (b / "chrome" / "Crashpad").mkdir()                     # not a profile
    _touch(b / "chrome" / "Local State", b"{}")             # file, ignored
    _chromium_profile(b / "edge", "Default", apps=("telegram_web",))
    _firefox_profile(b / "firefox", "ab12cd.default-release", apps=("whatsapp_web",))
    (b / "firefox_cache" / "ab12cd.default-release" / "cache2").mkdir(parents=True)
    _chromium_profile(b / "whatsapp_desktop" / "EBWebView", "Default")
    (b / "unknown_browser" / "Default").mkdir(parents=True)  # ignored

    assert detect_layout(tmp_path) == "collection"
    found = {(p.browser, p.engine, p.profile): p for p in discover_profiles(tmp_path)}
    assert set(found) == {
        ("chrome", "chromium", "Default"),
        ("chrome", "chromium", "Profile 1"),
        ("edge", "chromium", "Default"),
        ("firefox", "gecko", "ab12cd.default-release"),
        ("firefox", "gecko_cache", "ab12cd.default-release"),
        ("whatsapp_desktop", "webview2", "Default"),
    }
    chrome = found[("chrome", "chromium", "Default")]
    assert chrome.origins == ("whatsapp_web", "telegram_web")
    assert chrome.has_indexeddb and chrome.has_local_storage and chrome.has_history
    assert found[("chrome", "chromium", "Profile 1")].origins == ()
    assert found[("firefox", "gecko", "ab12cd.default-release")].origins == ("whatsapp_web",)
    assert found[("firefox", "gecko_cache", "ab12cd.default-release")].has_cache


def test_image_layout_with_users(tmp_path):
    local = tmp_path / "Users" / "alice" / "AppData" / "Local"
    roaming = tmp_path / "Users" / "alice" / "AppData" / "Roaming"
    _chromium_profile(local / "BraveSoftware" / "Brave-Browser" / "User Data", "Default", apps=("whatsapp_web",))
    _firefox_profile(roaming / "Mozilla" / "Firefox" / "Profiles", "x.default")
    (tmp_path / "Users" / "Public").mkdir()

    assert detect_layout(tmp_path) == "image"
    profiles = discover_profiles(tmp_path)
    assert {(p.user, p.browser, p.profile) for p in profiles} == {
        ("alice", "brave", "Default"),
        ("alice", "firefox", "x.default"),
    }


def test_unknown_layout_rejected(tmp_path):
    with pytest.raises(ValueError):
        discover_profiles(tmp_path)


def test_cli_discover(tmp_path, capsys):
    _chromium_profile(tmp_path / "browsers" / "chrome", "Default", apps=("whatsapp_web",))
    assert main(["discover", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "1 profile(s) found" in out and "whatsapp_web" in out
    assert main(["discover", str(tmp_path), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data[0]["browser"] == "chrome" and data[0]["origins"] == ["whatsapp_web"]
    assert main(["discover", str(tmp_path / "nothing")]) == 2


def test_whatsapp_desktop_path_is_the_webview2_cache():
    """Lab VM 2026-12-08: WhatsApp Desktop keeps its WhatsApp Web IndexedDB under
    LocalCache/EBWebView/Default, not LocalState (which the first catalog assumed)."""
    spec = browser_specs()["whatsapp_desktop"]
    assert spec["path"].endswith("/LocalCache") and spec["engine"] == "webview2"
