"""Unit tests for harness.measure — no AWS calls, a fake DetectionStore is enough."""
from datetime import datetime, timedelta, timezone

import pytest

from attacks.base import Scenario
from harness import measure
from harness.common import iso


class FakeStore:
    def __init__(self, items):
        self._items = items

    def recent(self, minutes=60, limit=50):
        return list(self._items)

    def get(self, detection_id):
        for i in self._items:
            if i["detection_id"] == detection_id:
                return i
        return None


T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def det(key="ADMIN_PRIVILEGE_GRANT", detection_id="d1", detected_at=T0, event_time=None, status="OPEN", **extra):
    item = {"key": key, "detection_id": detection_id, "detected_at": iso(detected_at),
            "event_time": iso(event_time or (detected_at - timedelta(seconds=5))),
            "remediation": {"status": status, "action": "QUARANTINE_IAM_USER", "completed_at": None}, "ai": {}}
    item.update(extra)
    return item


def test_find_detection_picks_earliest_matching_after_since():
    items = [det(detection_id="late", detected_at=T0 + timedelta(seconds=30)),
            det(detection_id="early", detected_at=T0 + timedelta(seconds=5)),
            det(detection_id="too-old", detected_at=T0 - timedelta(seconds=5))]
    store = FakeStore(items)
    found = measure.find_detection(store, "ADMIN_PRIVILEGE_GRANT", since=T0)
    assert found["detection_id"] == "early"


def test_find_detection_respects_key_and_match_predicate():
    items = [det(key="OTHER_KEY", detection_id="wrong-key"),
            det(key="ADMIN_PRIVILEGE_GRANT", detection_id="right-key", resource="x")]
    store = FakeStore(items)
    assert measure.find_detection(store, "ADMIN_PRIVILEGE_GRANT", since=T0,
                                  match=lambda d: d.get("resource") == "nope") is None
    assert measure.find_detection(store, "ADMIN_PRIVILEGE_GRANT", since=T0,
                                  match=lambda d: d.get("resource") == "x")["detection_id"] == "right-key"


def test_wait_for_detection_polls_then_finds(monkeypatch):
    calls = {"n": 0}
    store = FakeStore([])

    def fake_recent(minutes=60, limit=50):
        calls["n"] += 1
        return [det(detected_at=T0 + timedelta(seconds=1))] if calls["n"] >= 3 else []

    store.recent = fake_recent
    sleeps = []
    result = measure.wait_for_detection(store, "ADMIN_PRIVILEGE_GRANT", since=T0, timeout_s=100,
                                        poll_s=1, sleeper=sleeps.append,
                                        clock=iter([0, 1, 2, 3, 4]).__next__)
    assert result is not None
    assert len(sleeps) == 2  # polled twice before the third call found it


def test_wait_for_detection_times_out(monkeypatch):
    store = FakeStore([])
    clock = iter([0, 5, 11]).__next__
    result = measure.wait_for_detection(store, "ADMIN_PRIVILEGE_GRANT", since=T0, timeout_s=10,
                                        poll_s=1, sleeper=lambda s: None, clock=clock)
    assert result is None


def test_wait_for_resolution_returns_on_terminal_status():
    store = FakeStore([det(status="SUCCEEDED")])
    result = measure.wait_for_resolution(store, "d1", timeout_s=10, poll_s=1, sleeper=lambda s: None,
                                         clock=iter([0, 1]).__next__)
    assert result["remediation"]["status"] == "SUCCEEDED"


def test_wait_for_resolution_times_out_and_returns_latest():
    store = FakeStore([det(status="OPEN")])
    result = measure.wait_for_resolution(store, "d1", timeout_s=5, poll_s=1, sleeper=lambda s: None,
                                         clock=iter([0, 6]).__next__)
    assert result["remediation"]["status"] == "OPEN"


@pytest.mark.parametrize("status,expected", [
    ("SUCCEEDED", "contained"), ("PENDING_APPROVAL", "pending_approval"),
    ("FAILED", "containment_failed"), ("NOT_APPLICABLE", "detected_only"),
])
def test_outcome_of(status, expected):
    assert measure.outcome_of(det(status=status)) == expected


def test_outcome_of_missing_detection_is_missed():
    assert measure.outcome_of(None) == "missed"


def _scn():
    return Scenario(id="s1", title="t", cases=("capital-one-2019",), detection_key="ADMIN_PRIVILEGE_GRANT",
                    engine="live-api", level="real-action", summary="s", run=lambda c: {}, cleanup=lambda c: None)


def test_build_result_computes_positive_durations():
    d = det(detected_at=T0 + timedelta(seconds=12), event_time=T0, status="SUCCEEDED")
    d["remediation"]["completed_at"] = iso(T0 + timedelta(seconds=40))
    result = measure.build_result(_scn(), started=T0, det=d, info={}, account="123456789012", region="us-east-1")
    assert result["time_to_detect_s"] == 12.0
    assert result["time_to_contain_s"] == 40.0
    assert result["outcome"] == "contained"
    assert result["account"] == "********9012"


def test_build_result_handles_clock_skew_by_falling_back_to_started():
    # event_time claims detection happened BEFORE the attack (bad clock): must not go negative.
    d = det(detected_at=T0 + timedelta(seconds=5), event_time=T0 + timedelta(seconds=999))
    result = measure.build_result(_scn(), started=T0, det=d, info={}, account="123456789012", region="us-east-1")
    assert result["time_to_detect_s"] == 5.0
    assert any("clock skew" in n for n in result["notes"])


def test_build_result_missing_detection_is_missed_with_nulls():
    result = measure.build_result(_scn(), started=T0, det=None, info={}, account="123456789012", region="us-east-1")
    assert result["outcome"] == "missed"
    assert result["time_to_detect_s"] is None
    assert result["detected_at"] is None


def test_build_result_flags_ai_technique_mismatch():
    d = det(status="SUCCEEDED")
    d["ai"] = {"likely_mitre_technique": "T9999", "verdict": "true_positive", "confidence": 0.9}
    result = measure.build_result(_scn(), started=T0, det=d, info={}, account="123456789012", region="us-east-1")
    assert result["ai"]["technique_matches_catalog"] is False
