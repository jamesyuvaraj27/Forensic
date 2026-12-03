"""Locate browser profiles and messenger storage in collected evidence.

Two layouts are supported:

* **collection layout**: produced by the lab collection script::

      <root>/browsers/<browser_id>/<contents of the browser's data directory>

* **image layout**: a mounted disk image or copied ``C:`` volume::

      <root>/Users/<user>/AppData/{Local,Roaming}/<browser data path>

Discovery is read-only: it only lists directories and checks for marker files.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

_APPDATA_DIRS = {"LOCALAPPDATA": "AppData/Local", "APPDATA": "AppData/Roaming"}


@lru_cache(maxsize=1)
def load_catalog() -> dict[str, Any]:
    text = resources.files("wmforensics.discover").joinpath("browser_paths.json").read_text("utf-8")
    return json.loads(text)


def browser_specs() -> dict[str, dict[str, Any]]:
    return {b["id"]: b for b in load_catalog()["browsers"]}


@dataclass(frozen=True)
class BrowserProfile:
    browser: str
    engine: str
    profile: str
    path: Path
    user: str | None = None
    has_indexeddb: bool = False
    has_local_storage: bool = False
    has_history: bool = False
    has_cache: bool = False
    origins: tuple[str, ...] = field(default_factory=tuple)  # e.g. ("whatsapp_web",)

    def to_dict(self) -> dict[str, Any]:
        d = self.__dict__.copy()
        d["path"] = str(self.path)
        d["origins"] = list(self.origins)
        return d


# --- per-engine profile detection ------------------------------------------------

def _chromium_profile_dirs(data_dir: Path) -> list[Path]:
    """Chromium 'User Data' (or WebView2 'EBWebView') children that are profiles."""
    out = []
    for child in sorted(p for p in data_dir.iterdir() if p.is_dir()):
        if (child / "Preferences").is_file() or child.name == "Default" or child.name.startswith("Profile "):
            out.append(child)
    return out


def _chromium_origins(profile_dir: Path) -> tuple[str, ...]:
    idb = profile_dir / "IndexedDB"
    found = []
    for app, spec in load_catalog()["origins"].items():
        if (idb / spec["chromium_idb"]).is_dir():
            found.append(app)
    return tuple(found)


def _chromium_profile(browser: str, engine: str, d: Path, user: str | None) -> BrowserProfile:
    return BrowserProfile(
        browser=browser,
        engine=engine,
        profile=d.name,
        path=d,
        user=user,
        has_indexeddb=(d / "IndexedDB").is_dir(),
        has_local_storage=(d / "Local Storage").is_dir(),
        has_history=(d / "History").is_file(),
        has_cache=(d / "Cache").is_dir() or (d / "Service Worker" / "CacheStorage").is_dir(),
        origins=_chromium_origins(d),
    )


def _gecko_origins(profile_dir: Path) -> tuple[str, ...]:
    storage = profile_dir / "storage" / "default"
    found = []
    for app, spec in load_catalog()["origins"].items():
        if storage.is_dir() and any(
            p.is_dir() and p.name.startswith(spec["gecko_storage"]) for p in storage.iterdir()
        ):
            found.append(app)
    return tuple(found)


def _gecko_profiles(data_dir: Path, user: str | None) -> list[BrowserProfile]:
    out = []
    for d in sorted(p for p in data_dir.iterdir() if p.is_dir()):
        markers = ("prefs.js", "places.sqlite", "times.json")
        if not any((d / m).is_file() for m in markers) and not (d / "storage").is_dir():
            continue
        out.append(
            BrowserProfile(
                browser="firefox",
                engine="gecko",
                profile=d.name,
                path=d,
                user=user,
                has_indexeddb=(d / "storage" / "default").is_dir(),
                has_local_storage=(d / "webappsstore.sqlite").is_file() or (d / "storage" / "default").is_dir(),
                has_history=(d / "places.sqlite").is_file(),
                has_cache=(d / "cache2").is_dir(),
                origins=_gecko_origins(d),
            )
        )
    return out


def _gecko_cache_profiles(data_dir: Path, user: str | None) -> list[BrowserProfile]:
    return [
        BrowserProfile("firefox", "gecko_cache", d.name, d, user, has_cache=True)
        for d in sorted(p for p in data_dir.iterdir() if p.is_dir())
        if (d / "cache2").is_dir()
    ]


def _webview2_profiles(data_dir: Path, user: str | None, browser: str) -> list[BrowserProfile]:
    out = []
    for ebw in sorted(data_dir.rglob("EBWebView")):
        if ebw.is_dir():
            out.extend(_chromium_profile(browser, "webview2", d, user) for d in _chromium_profile_dirs(ebw))
    return out


def _profiles_in(browser_id: str, data_dir: Path, user: str | None) -> list[BrowserProfile]:
    spec = browser_specs()[browser_id]
    if not data_dir.is_dir():
        return []
    engine = spec["engine"]
    if engine == "chromium":
        return [_chromium_profile(browser_id, engine, d, user) for d in _chromium_profile_dirs(data_dir)]
    if engine == "gecko":
        return _gecko_profiles(data_dir, user)
    if engine == "gecko_cache":
        return _gecko_cache_profiles(data_dir, user)
    if engine == "webview2":
        return _webview2_profiles(data_dir, user, browser_id)
    raise ValueError(f"unknown engine {engine!r}")


# --- public API ---------------------------------------------------------------------

def detect_layout(root: Path) -> str:
    if (root / "browsers").is_dir():
        return "collection"
    if (root / "Users").is_dir():
        return "image"
    raise ValueError(f"{root}: neither a collection (browsers/) nor an image (Users/) layout")


def discover_profiles(root: str | Path) -> list[BrowserProfile]:
    """Return every browser profile found under ``root`` (collection or image layout)."""
    root = Path(root)
    layout = detect_layout(root)
    found: list[BrowserProfile] = []
    if layout == "collection":
        for bdir in sorted(p for p in (root / "browsers").iterdir() if p.is_dir()):
            if bdir.name in browser_specs():
                found.extend(_profiles_in(bdir.name, bdir, None))
        return found
    for user_dir in sorted(p for p in (root / "Users").iterdir() if p.is_dir()):
        for spec in browser_specs().values():
            data_dir = user_dir / _APPDATA_DIRS[spec["base"]] / spec["path"]
            found.extend(_profiles_in(spec["id"], data_dir, user_dir.name))
    return found
