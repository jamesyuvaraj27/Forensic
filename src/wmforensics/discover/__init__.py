"""Locate browser profiles (Chrome, Edge, Brave, Firefox, WebView2) per Windows user."""

from wmforensics.discover.profiles import (
    BrowserProfile,
    browser_specs,
    detect_layout,
    discover_profiles,
    load_catalog,
)

__all__ = ["BrowserProfile", "browser_specs", "detect_layout", "discover_profiles", "load_catalog"]
