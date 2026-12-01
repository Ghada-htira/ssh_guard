"""Tests du mode flux des détecteurs et du moteur."""
import random
from datetime import datetime, timedelta

import pytest

from ssh_guard.alerts import Severity
from ssh_guard.detectors import (BruteForceDetector, CompromiseDetector, Detector,
                                 UserEnumerationDetector)
from ssh_guard.engine import DetectionEngine
from ssh_guard.models import EventType, LogEntry

T0 = datetime(2025, 12, 10, 6, 0, 0)
FAIL = EventType.FAILED_PASSWORD
OK = EventType.ACCEPTED


def ev(seconds, ip="1.1.1.1", user="root", kind=FAIL):
    return LogEntry(T0 + timedelta(seconds=seconds), ip, user, kind)


def feed_all(detector, entries):
    """Retourne la liste des (indice de l'événement, alerte) produits au fil de l'eau."""
    out = []
    for i, entry in enumerate(entries):
        out.extend((i, a) for a in detector.feed(entry))
    return out


# ---------- BruteForce ----------

def test_bruteforce_realtime_alerts_at_threshold_not_later():
    det = BruteForceDetector(threshold=3, window_minutes=10, realtime=True)
    got = feed_all(det, [ev(i) for i in range(6)])
    assert [(i, a.severity, a.count) for i, a in got] == [(2, Severity.MEDIUM, 3)]


def test_bruteforce_realtime_escalates_once_to_high():
    det = BruteForceDetector(threshold=3, window_minutes=10, realtime=True)
    got = feed_all(det, [ev(i) for i in range(20)])
    assert [(i, a.severity) for i, a in got] == [(2, Severity.MEDIUM), (8, Severity.HIGH)]
    assert det.flush() == []


def test_bruteforce_realtime_below_threshold_no_alert():
    det = BruteForceDetector(threshold=5, window_minutes=1, realtime=True)
    assert feed_all(det, [ev(0), ev(30), ev(90), ev(150), ev(210), ev(270)]) == []


def test_bruteforce_realtime_new_episode_after_pause():
    det = BruteForceDetector(threshold=3, window_minutes=1, realtime=True)
    first = [ev(0), ev(1), ev(2)]
    second = [ev(1000), ev(1001), ev(1002)]
    assert len(feed_all(det, first + second)) == 2


def test_bruteforce_non_realtime_waits_for_end_of_episode():
    det = BruteForceDetector(threshold=3, window_minutes=1)
    assert feed_all(det, [ev(0), ev(1), ev(2), ev(3)]) == []
    (alert,) = det.flush()
    assert alert.count == 4


def test_detect_can_be_called_twice():
    det = BruteForceDetector(threshold=3, window_minutes=10)
    entries = [ev(i) for i in range(5)]
    assert det.detect(entries) == det.detect(entries)


# ---------- UserEnumeration ----------

def test_enumeration_realtime_alerts_at_kth_distinct_user_then_escalates():
    det = UserEnumerationDetector(min_users=2, realtime=True)
    users = ["a", "b", "b", "c", "d", "e", "f"]
    got = feed_all(det, [ev(i, user=u) for i, u in enumerate(users)])
    assert [(i, a.severity) for i, a in got] == [(1, Severity.MEDIUM), (6, Severity.HIGH)]


def test_enumeration_realtime_repeated_user_not_counted():
    det = UserEnumerationDetector(min_users=3, realtime=True)
    assert feed_all(det, [ev(i, user=u) for i, u in enumerate(["a", "a", "b", "b"])]) == []


# ---------- Compromise ----------

def test_compromise_feed_alerts_immediately():
    det = CompromiseDetector(threshold=3, window_minutes=10)
    entries = [ev(0), ev(1), ev(2), ev(3, kind=OK, user="bob")]
    got = feed_all(det, entries)
    assert [(i, a.severity) for i, a in got] == [(3, Severity.CRITICAL)]


# ---------- Cohérence lot / flux ----------

@pytest.mark.parametrize("seed", range(5))
def test_batch_and_stream_give_same_alerts(seed):
    """detect() (lot) et feed()+flush() (flux) produisent les mêmes alertes."""
    rng = random.Random(seed)
    entries = [
        ev(i * rng.randint(1, 90), ip=f"10.0.0.{rng.randint(1, 4)}",
           user=rng.choice("abcdefg"), kind=rng.choice([FAIL, FAIL, FAIL, OK]))
        for i in range(1, 300)
    ]
    entries.sort(key=lambda e: e.timestamp)
    for make in (lambda: BruteForceDetector(3, 5), lambda: UserEnumerationDetector(3),
                 lambda: CompromiseDetector(3, 5)):
        batch = make().detect(entries)
        streamed = make()
        streamed.reset()
        alerts = [a for e in entries for a in streamed.feed(e)] + streamed.flush()
        assert alerts == batch


# ---------- Moteur ----------

def test_engine_stream_matches_run_in_non_realtime():
    entries = [ev(i, user=f"u{i}") for i in range(12)] + [ev(30, kind=OK, user="x")]
    make = lambda: [BruteForceDetector(5, 10), UserEnumerationDetector(5), CompromiseDetector(5, 10)]
    expected = DetectionEngine(make()).run(entries)
    engine = DetectionEngine(make())
    engine.start_stream()
    got = [a for e in entries for a in engine.feed(e)] + engine.flush()
    assert sorted(got, key=lambda a: (-int(a.severity), a.start)) == expected


def test_engine_feed_collects_alerts_from_all_detectors():
    engine = DetectionEngine([BruteForceDetector(2, 10, realtime=True),
                              UserEnumerationDetector(2, realtime=True)])
    engine.start_stream()
    assert engine.feed(ev(0, user="a")) == []
    alerts = engine.feed(ev(1, user="b"))
    assert {a.rule for a in alerts} == {"BRUTE_FORCE", "USER_ENUMERATION"}


def test_engine_rejects_detector_without_stream_support():
    class BatchOnly(Detector):
        def detect(self, entries):
            return []

    engine = DetectionEngine([BatchOnly()])
    assert engine.run([]) == []          # le mode lot reste possible
    with pytest.raises(TypeError, match="BatchOnly"):
        engine.start_stream()
