"""Prefetch, EVTX and timeline/correlation, on synthetic inputs only (no lab data in the repository)."""
import csv
import json
import sys
import types
from datetime import datetime, timedelta, timezone

import pytest

from wmforensics.cli import main
from wmforensics.os_artifacts import evtx as evtx_mod
from wmforensics.os_artifacts.prefetch import filetime_to_utc, prefetch_records, read_prefetch
from wmforensics.parsers.base import ParseContext, SourceHasher
from wmforensics.timeline.build import (
    activity_spans, build_timeline, correlate, correlation_summary, describe, load_jsonl, write_timeline_csv,
)

UTC = timezone.utc
FT_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)


def to_filetime(dt):
    return int((dt - FT_EPOCH).total_seconds() * 10_000_000)


# --- Prefetch ---------------------------------------------------------------------------
class FakePf:
    data = {}

    def open(self, path):
        self.info = self.data[path.replace("\\", "/").rsplit("/", 1)[-1]]

    def get_last_run_time_as_integer(self, i):
        times = self.info["times"]
        if i < len(times) and times[i] == "err":
            raise OSError("bad slot")
        return times[i] if i < len(times) else 0

    @property
    def executable_filename(self):
        return self.info["exe"]

    run_count = property(lambda self: self.info["count"])
    format_version = property(lambda self: 31)

    def close(self):
        pass


FAKE_SCCA = types.SimpleNamespace(file=FakePf)


def test_filetime():
    assert filetime_to_utc(0) is None
    t = datetime(2026, 12, 8, 16, 30, tzinfo=UTC)
    assert filetime_to_utc(to_filetime(t)) == t


def test_prefetch_records(tmp_path):
    t1 = datetime(2026, 12, 8, 16, 0, tzinfo=UTC)
    FakePf.data = {
        "CHROME.EXE-1.pf": {"exe": "CHROME.EXE", "count": 3,
                            "times": [to_filetime(t1), "err", to_filetime(t1 - timedelta(hours=1))]},
        "NOTEPAD.EXE-2.pf": {"exe": "NOTEPAD.EXE", "count": 1, "times": [to_filetime(t1)]},
    }
    for name in FakePf.data:
        (tmp_path / name).write_bytes(b"MAM\x04dummy")
    info = read_prefetch(tmp_path / "CHROME.EXE-1.pf", FAKE_SCCA)
    assert info["run_count"] == 3 and len(info["run_times"]) == 2
    ctx = ParseContext(case_id="C", run_id="R", evidence_root=tmp_path)
    recs = list(prefetch_records(tmp_path, ctx, SourceHasher(tmp_path), scca_module=FAKE_SCCA))
    assert [r.extra["process"] for r in recs] == ["chrome.exe", "chrome.exe"]
    assert recs[0].timestamp_utc == t1 and recs[0].extra["run_index"] == 0
    assert recs[0].source_path == "CHROME.EXE-1.pf"
    everything = list(prefetch_records(tmp_path, ctx, scca_module=FAKE_SCCA, pattern=None))
    assert len(everything) == 3


def test_prefetch_damaged_file_is_skipped_and_reported(tmp_path):
    t1 = datetime(2026, 12, 8, 16, 0, tzinfo=UTC)
    FakePf.data = {"FIREFOX.EXE-1.pf": {"exe": "FIREFOX.EXE", "count": 1, "times": [to_filetime(t1)]},
                   "SVCHOST.EXE-2.pf": {"exe": "SVCHOST.EXE", "count": 1, "times": [to_filetime(t1)]},
                   "WRONGNAME.pf": {"exe": "NOTEPAD.EXE", "count": 1, "times": [to_filetime(t1)]}}
    for name in [*FakePf.data, "BRAVE.EXE-3.pf"]:            # BRAVE has no fake entry: open() fails
        (tmp_path / name).write_bytes(b"x")

    class Broken(FakePf):
        def open(self, path):
            if "BRAVE" in path:
                raise OSError("pyscca_file_open: unable to open file. more detail")
            super().open(path)

    ctx = ParseContext(case_id="C", run_id="R")
    damage = []
    recs = list(prefetch_records(tmp_path, ctx, scca_module=types.SimpleNamespace(file=Broken), damage=damage))
    assert [r.extra["process"] for r in recs] == ["firefox.exe"]       # svchost never opened; WRONGNAME filtered
    assert damage == ["BRAVE.EXE-3.pf: unreadable (pyscca_file_open: unable to open file)"]
    assert list(prefetch_records(tmp_path / "BRAVE.EXE-3.pf", ctx,
                                 scca_module=types.SimpleNamespace(file=Broken))) == []


# --- EVTX -------------------------------------------------------------------------------
NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def ev_xml(provider, eid, when, data=None, rid=1):
    d = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in (data or {}).items())
    return (f'<Event xmlns="{NS}"><System><Provider Name="{provider}"/><EventID>{eid}</EventID>'
            f'<TimeCreated SystemTime="{when}"/><EventRecordID>{rid}</EventRecordID></System>'
            f"<EventData>{d}</EventData></Event>")


SEC = "Microsoft-Windows-Security-Auditing"
EVENTS = [
    ev_xml(SEC, 4688, "2026-12-08T16:00:00.1234567Z",
           {"NewProcessName": r"C:\Program Files\Google\Chrome\Application\chrome.exe", "NewProcessId": "0x10",
            "ParentProcessName": r"C:\Windows\explorer.exe", "CommandLine": "secret --url"}),
    ev_xml(SEC, 4688, "2026-12-08T16:00:01Z", {"NewProcessName": r"C:\Windows\notepad.exe"}),
    ev_xml(SEC, 4624, "2026-12-08T15:00:00Z", {"TargetUserName": "lab", "LogonType": "2"}),
    ev_xml(SEC, 4624, "2026-12-08T15:00:01Z", {"TargetUserName": "SYSTEM", "LogonType": "5"}),
    ev_xml(SEC, 4616, "2026-12-08T16:10:00Z", {"PreviousTime": "a", "NewTime": "b"}),
    ev_xml("Microsoft-Windows-Kernel-General", 12, "2026-12-08T14:00:00Z"),
    ev_xml("Microsoft-Windows-Power-Troubleshooter", 1, "2026-12-08T14:30:00Z"),
    ev_xml("SomethingElse", 9999, "2026-12-08T14:30:00Z"),
]


def test_parse_event_xml_and_classify():
    ev = evtx_mod.parse_event_xml(EVENTS[0])
    assert ev["event_id"] == 4688 and ev["record_id"] == 1
    assert ev["time"] == datetime(2026, 12, 8, 16, 0, 0, 123456, tzinfo=UTC)
    rx = __import__("re").compile(evtx_mod.DEFAULT_PROCESS_PATTERN, 2)
    names = [evtx_mod.classify(evtx_mod.parse_event_xml(x), rx) for x in EVENTS]
    assert names == ["process_start", None, "logon", None, "clock_changed", "os_start", "resume", None]
    assert evtx_mod.classify(evtx_mod.parse_event_xml(EVENTS[1]), None) == "process_start"
    assert evtx_mod.parse_event_xml("<not xml") is None
    assert evtx_mod.parse_event_xml(f'<Event xmlns="{NS}"/>') is None
    assert evtx_mod.parse_event_xml(f'<Event xmlns="{NS}"><System><EventID>x</EventID></System></Event>') is None
    assert evtx_mod._parse_time("") is None and evtx_mod._parse_time("garbage") is None
    assert evtx_mod._parse_time("2026-12-08T16:00:00").tzinfo == UTC


def fake_evtx_module(monkeypatch, xml_list):
    class Rec:
        def __init__(self, x):
            self.x = x

        def xml(self):
            if self.x == "BOOM":
                raise ValueError("damaged")
            return self.x

    class FakeEvtx:
        def __init__(self, path):
            self.path = path

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def records(self):
            return [Rec(x) for x in xml_list]

    pkg = types.ModuleType("Evtx")
    mod = types.ModuleType("Evtx.Evtx")
    mod.Evtx = FakeEvtx
    monkeypatch.setitem(sys.modules, "Evtx", pkg)
    monkeypatch.setitem(sys.modules, "Evtx.Evtx", mod)


def test_evtx_records(tmp_path, monkeypatch):
    fake_evtx_module(monkeypatch, EVENTS + ["BOOM", "<bad"])
    (tmp_path / "Security.evtx").write_bytes(b"ElfFile\x00")
    ctx = ParseContext(case_id="C", run_id="R", evidence_root=tmp_path)
    recs = list(evtx_mod.evtx_records(tmp_path, ctx))
    names = [r.extra["event"] for r in recs]
    assert names == ["process_start", "logon", "clock_changed", "os_start", "resume"]
    start = recs[0].extra
    assert start["process"] == "chrome.exe" and "CommandLine" not in start
    assert recs[0].source_path == "Security.evtx"
    assert len(list(evtx_mod.evtx_records(tmp_path / "Security.evtx", ctx, process_pattern=None))) == 6


# --- timeline / correlation -------------------------------------------------------------
def msg(app, key, t, from_me=True, **extra):
    return {"artifact_type": "message", "timestamp_utc": t.isoformat(), "browser": app, "artifact_id": key + app,
            "record_state": "live", "source_path": "x",
            "extra": {"msg_key": key, "msg_type": "chat", "from_me": from_me, "lifecycle": extra.get("lc", []),
                      "leveldb_state": "current", **({"edit_time_utc": extra["edit"]} if "edit" in extra else {})}}


def os_ev(event, t, process=None, source="evtx", **extra):
    e = {"source": source, "event": event, **extra}
    if process:
        e["process"] = process
    return {"artifact_type": "os_event", "timestamp_utc": t.isoformat(), "artifact_id": f"{event}{t}",
            "record_state": "live", "source_path": "y", "extra": e}


T0 = datetime(2026, 12, 8, 16, 0, tzinfo=UTC)


def lab_records():
    return [
        os_ev("os_start", T0 - timedelta(hours=3)),
        *[os_ev("process_start", T0 + timedelta(minutes=m), "chrome.exe") for m in (0, 20, 40)],
        os_ev("process_run", T0 + timedelta(minutes=50), "chrome.exe", source="prefetch", run_index=0, run_count=9),
        os_ev("clock_changed", T0 + timedelta(minutes=31), PreviousTime="a", NewTime="b"),
        os_ev("logon", T0 - timedelta(hours=2), TargetUserName="lab", LogonType="2"),
        os_ev("os_stop", T0 + timedelta(hours=2)),
        os_ev("process_start", T0 + timedelta(hours=2, minutes=10), "chrome.exe"),
        msg("chrome", "k1", T0 + timedelta(minutes=10)),
        msg("chrome", "k1", T0 + timedelta(minutes=10)),                    # second version, same key
        msg("chrome", "k2", T0 + timedelta(minutes=30), from_me=False, lc=["edited"], edit="2026-12-08T16:31:00"),
        msg("chrome", "old", T0 - timedelta(days=2)),                       # synced history: outside spans
        msg("firefox", "f1", T0 + timedelta(minutes=10)),                   # no firefox process at all
        {"artifact_type": "history", "timestamp_utc": T0.isoformat(), "content_preview": "https://web.whatsapp.com/",
         "artifact_id": "h", "extra": {}},
        {"artifact_type": "cache", "timestamp_utc": T0.isoformat(), "artifact_id": "c", "extra": {}},
        {"artifact_type": "message", "timestamp_utc": None, "extra": {}},
    ]


def test_activity_spans():
    b = [T0 + timedelta(minutes=30)]
    s = activity_spans([T0, T0 + timedelta(minutes=10), T0 + timedelta(minutes=40), T0 + timedelta(hours=3)], b)
    assert s == [(T0, T0 + timedelta(minutes=10)), (T0 + timedelta(minutes=40), T0 + timedelta(minutes=40)),
                 (T0 + timedelta(hours=3), T0 + timedelta(hours=3))]
    assert activity_spans([], b) == []


def test_build_timeline_and_describe(tmp_path):
    ist = timezone(timedelta(hours=5, minutes=30))
    ev = build_timeline(lab_records(), ist)
    assert [e.time_utc for e in ev] == sorted(e.time_utc for e in ev)
    assert sum(e.event == "message" for e in ev) == 4             # k1 collapsed to one line
    assert len(build_timeline(lab_records(), all_versions=True)) == len(ev) + 1
    k2 = next(e for e in ev if "k2"[-2:] in e.detail and e.event == "message" and "received" in e.detail)
    assert "[edited]" in k2.detail and "edited@" in k2.detail
    assert ev[0].time_local.startswith("2026-12-06")
    win = build_timeline(lab_records(), start=T0, end=T0 + timedelta(minutes=15))
    assert all(T0.isoformat() <= e.time_utc <= (T0 + timedelta(minutes=15)).isoformat() for e in win)
    by_event = {e.event: e for e in ev}
    assert by_event["logon"].detail == "lab type=2"
    assert by_event["clock_changed"].detail == "a -> b"
    assert by_event["process_run"].detail == "chrome.exe run[0] of 9"
    assert by_event["visit"].detail.startswith("https://web.whatsapp")
    assert describe({"artifact_type": "weird"})[0] == "weird"
    out = tmp_path / "tl.csv"
    write_timeline_csv(ev, out)
    assert len(list(csv.DictReader(open(out, encoding="utf-8")))) == len(ev)


def test_correlate():
    res = {c.msg_key: c for c in correlate(lab_records())}
    assert res["k1"].corroborated and res["k1"].evidence == "evtx:chrome.exe"
    assert res["k1"].span_start_utc == T0.isoformat()
    assert res["k2"].corroborated and res["k2"].clock_change_nearby
    assert not res["old"].corroborated and res["old"].span_start_utc is None
    assert not res["f1"].corroborated and res["f1"].nearest_process_start_s is None
    summary = correlation_summary(list(res.values()))
    assert summary["chrome"]["messages"] == 3 and summary["chrome"]["corroborated"] == 2
    assert summary["chrome"]["clock_flags"] == 1
    assert summary["firefox"]["median_gap_s"] is None and summary["firefox"]["rate"] == 0.0


def test_cli_timeline(tmp_path, capsys):
    f = tmp_path / "r.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in lab_records()), encoding="utf-8")
    assert load_jsonl([f])[0]["extra"]["event"] == "os_start"
    out, corr = tmp_path / "t.csv", tmp_path / "c.csv"
    assert main(["timeline", str(f), "-o", str(out), "--correlation-out", str(corr),
                 "--start", "2026-12-06T00:00:00+05:30"]) == 0
    text = capsys.readouterr().out
    assert "2/3 corroborated" in text and out.exists() and corr.exists()
    assert main(["timeline", str(tmp_path / "missing.jsonl")]) == 2
    assert main(["timeline", str(f), "--start", "2026-12-08T00:00:00"]) == 2
    assert main(["timeline", str(f), "--end", "not-a-date"]) == 2
    os_only = tmp_path / "os.jsonl"
    os_only.write_text(json.dumps(lab_records()[0]), encoding="utf-8")
    assert main(["timeline", str(os_only)]) == 0


def test_cli_parse_prefetch_and_evtx(tmp_path, monkeypatch, capsys):
    FakePf.data = {"MSEDGE.EXE-1.pf": {"exe": "MSEDGE.EXE", "count": 1, "times": [to_filetime(T0)]}}
    (tmp_path / "MSEDGE.EXE-1.pf").write_bytes(b"x")
    monkeypatch.setitem(sys.modules, "pyscca", FAKE_SCCA)
    out = tmp_path / "pf.jsonl"
    assert main(["parse", "prefetch", str(tmp_path), "--run-id", "R", "-o", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8").splitlines()[0])["extra"]["process"] == "msedge.exe"
    fake_evtx_module(monkeypatch, EVENTS)
    (tmp_path / "System.evtx").write_bytes(b"x")
    assert main(["parse", "evtx", str(tmp_path / "System.evtx"), "--run-id", "R", "--all"]) == 0
    assert "6 record(s)" in capsys.readouterr().out
