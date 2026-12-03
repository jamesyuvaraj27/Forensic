from datetime import datetime, timedelta, timezone

import pytest

from wmforensics.core.models import ArtifactType, EvidenceRecord, RecordState

SRC_SHA = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
T0 = datetime(2026, 12, 3, 10, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def make_record():
    """Factory for synthetic evidence records (no real data)."""

    def _make(**overrides):
        base = dict(
            case_id="CASE-TEST",
            run_id="RUN-001",
            source_path="evidence/chrome/Default/IndexedDB/test.leveldb",
            source_sha256=SRC_SHA,
            artifact_type=ArtifactType.MESSAGE,
            record_state=RecordState.LIVE,
            extractor="unit-test",
            extractor_version="0.0.0",
            browser="chrome",
            app="whatsapp_web",
            timestamp_utc=T0,
            sender="test-user-a",
            receiver="test-user-b",
            content_preview="Test msg 001",
        )
        base.update(overrides)
        return EvidenceRecord(**base)

    return _make


@pytest.fixture
def t0():
    return T0


@pytest.fixture
def minutes():
    return lambda n: T0 + timedelta(minutes=n)


def pytest_runtest_logreport(report):
    """On GitHub Actions, surface failures as public annotations (job logs need sign-in)."""
    import os

    if report.failed and os.environ.get("GITHUB_ACTIONS") == "true":
        text = str(report.longrepr)[-3000:]
        msg = text.replace("%", "%25").replace("\r", "").replace("\n", "%0A")
        title = report.nodeid.replace(":", "_").replace(",", "_")
        print(f"\n::error title={title}::{msg}", flush=True)
