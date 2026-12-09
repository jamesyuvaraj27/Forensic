"""Smoke tests for the paper figure script (synthetic inputs only)."""
import csv
import importlib.util
import json
from pathlib import Path

import pytest

pytest.importorskip("matplotlib")

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("make_figures", ROOT / "tools" / "paper" / "make_figures.py")
mf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mf)

FIELDS = ["run", "item_id", "action", "present", "original_recovered", "pre_edit_recovered"]


def _items(path, rows):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow(dict(zip(FIELDS, r)))


def test_counts_match_score_definitions():
    rows = [dict(zip(FIELDS, r)) for r in [
        ("c@T0", "A", "keep", "True", "True", "False"),
        ("c@T0", "B", "delete_everyone", "True", "False", "False"),
        ("c@T0", "C", "delete_me", "False", "False", "False"),
        ("c@T0", "D", "edit", "True", "True", "True"),
    ]]
    assert mf.counts(rows) == {"arr": (3, 4), "deleted": (0, 2), "pre_edit": (1, 1)}


def test_all_figures_written(tmp_path):
    items = tmp_path / "items.csv"
    _items(items, [
        ("chrome@T0", "A", "keep", "True", "True", "False"),
        ("chrome@T0", "B", "edit", "True", "True", "True"),
        ("chrome@T1H", "A", "keep", "True", "True", "False"),
        ("chrome@T1H", "B", "edit", "True", "True", "False"),
        ("firefox@T0", "A", "keep", "False", "False", "False"),
        ("firefox@T1H", "A", "keep", "False", "False", "False"),
    ])
    rec = tmp_path / "records"
    rec.mkdir()
    lines = [
        {"artifact_type": "os_event", "timestamp_utc": "2026-01-01T10:00:00+00:00",
         "extra": {"event": "process_start", "process": "chrome.exe", "source": "evtx"}},
        {"artifact_type": "os_event", "timestamp_utc": "2026-01-01T10:20:00+00:00",
         "extra": {"event": "process_start", "process": "chrome.exe", "source": "evtx"}},
        {"artifact_type": "message", "browser": "chrome", "timestamp_utc": "2026-01-01T10:10:00+00:00",
         "extra": {"msg_key": "k1"}},
        {"artifact_type": "message", "browser": "firefox", "timestamp_utc": "2026-01-01T10:15:00+00:00",
         "extra": {"msg_key": "k2"}},
    ]
    (rec / "r.jsonl").write_text("\n".join(json.dumps(x) for x in lines), encoding="utf-8")
    out = tmp_path / "figs"
    mf.main(["--out", str(out), "--png", "--recovery", str(items), "--recovery-phases", "T0",
             "--survival", str(items), "--timeline-records", str(rec),
             "--timeline-start", "2026-01-01 10:00", "--timeline-end", "2026-01-01 11:00", "--tz", "+00:00"])
    for name in ("fig_recovery", "fig_survival", "fig_timeline"):
        assert (out / f"{name}.pdf").stat().st_size > 1000
        assert (out / f"{name}.png").exists()
