from datetime import datetime, timedelta

import pytest

from ssh_guard.alerts import Severity
from ssh_guard.detectors import (BruteForceDetector, CompromiseDetector,
                                 Detector, UserEnumerationDetector)
from ssh_guard.engine import DetectionEngine
from ssh_guard.models import EventType, LogEntry

T0 = datetime(2025, 12, 10, 8, 0, 0)


def entry(seconds, ip="1.1.1.1", user="root", kind=EventType.FAILED_PASSWORD):
    return LogEntry(T0 + timedelta(seconds=seconds), ip, user, kind)


def fails(n, step=10, ip="1.1.1.1", start=0):
    return [entry(start + i * step, ip) for i in range(n)]


# --- BruteForceDetector -------------------------------------------------
def test_bruteforce_positive():
    alerts = BruteForceDetector(5, 10).detect(fails(6))
    assert len(alerts) == 1
    assert alerts[0].ip == "1.1.1.1" and alerts[0].count == 6
    assert alerts[0].severity is Severity.MEDIUM


def test_bruteforce_negative_below_threshold():
    assert BruteForceDetector(5, 10).detect(fails(4)) == []


def test_bruteforce_edge_exactly_threshold():
    assert len(BruteForceDetector(5, 10).detect(fails(5))) == 1


def test_bruteforce_edge_window_boundary():
    # 5 échecs étalés sur exactement 10 min : dans la fenêtre (inclusive)
    inside = [entry(i * 150) for i in range(5)]          # 0 ... 600 s
    assert len(BruteForceDetector(5, 10).detect(inside)) == 1
    # sur 10 min + 1 s : hors fenêtre
    outside = inside[:-1] + [entry(601)]
    assert BruteForceDetector(5, 10).detect(outside) == []


def test_bruteforce_ignores_other_ips_and_successes():
    mixed = fails(3, ip="1.1.1.1") + fails(3, ip="2.2.2.2") + [
        entry(5, kind=EventType.ACCEPTED)]
    assert BruteForceDetector(5, 10).detect(mixed) == []


def test_bruteforce_single_alert_per_episode_and_new_one_after_pause():
    events = fails(6) + fails(6, start=7200)
    assert len(BruteForceDetector(5, 10).detect(events)) == 2


def test_bruteforce_high_severity():
    assert BruteForceDetector(5, 10).detect(fails(15))[0].severity is Severity.HIGH


def test_invalid_parameters_rejected():
    with pytest.raises(ValueError):
        BruteForceDetector(0, 10)


# --- UserEnumerationDetector -------------------------------------------
def users(n, ip="3.3.3.3"):
    return [entry(i, ip, user=f"user{i}", kind=EventType.FAILED_PASSWORD_INVALID_USER)
            for i in range(n)]


def test_enumeration_positive():
    alerts = UserEnumerationDetector(5).detect(users(6))
    assert len(alerts) == 1 and alerts[0].ip == "3.3.3.3"


def test_enumeration_negative():
    assert UserEnumerationDetector(5).detect(users(4)) == []


def test_enumeration_edge_exactly_k():
    assert len(UserEnumerationDetector(5).detect(users(5))) == 1


def test_enumeration_same_user_repeated_does_not_count():
    events = [entry(i, "3.3.3.3", user="root") for i in range(20)]
    assert UserEnumerationDetector(5).detect(events) == []


# --- CompromiseDetector ------------------------------------------------
def test_compromise_positive():
    events = fails(5) + [entry(100, kind=EventType.ACCEPTED)]
    alerts = CompromiseDetector(5, 10).detect(events)
    assert len(alerts) == 1 and alerts[0].severity is Severity.CRITICAL


def test_compromise_negative_not_enough_failures():
    events = fails(4) + [entry(100, kind=EventType.ACCEPTED)]
    assert CompromiseDetector(5, 10).detect(events) == []


def test_compromise_negative_failures_too_old():
    events = fails(5) + [entry(3600, kind=EventType.ACCEPTED)]
    assert CompromiseDetector(5, 10).detect(events) == []


def test_compromise_edge_success_from_other_ip():
    events = fails(5) + [entry(100, ip="9.9.9.9", kind=EventType.ACCEPTED)]
    assert CompromiseDetector(5, 10).detect(events) == []


# --- DetectionEngine ---------------------------------------------------
def test_engine_sorts_by_severity_then_date():
    events = (fails(6, ip="1.1.1.1", start=500)          # MEDIUM, plus tard
              + fails(6, ip="2.2.2.2", start=0)           # MEDIUM, plus tôt
              + fails(5, ip="4.4.4.4", start=2000)
              + [entry(2100, ip="4.4.4.4", kind=EventType.ACCEPTED)])  # CRITICAL
    engine = DetectionEngine([BruteForceDetector(5, 10), CompromiseDetector(5, 10)])
    alerts = engine.run(iter(events))
    assert alerts[0].severity is Severity.CRITICAL
    medium_ips = [a.ip for a in alerts if a.rule == "BRUTE_FORCE" and a.severity is Severity.MEDIUM]
    assert medium_ips[:2] == ["2.2.2.2", "1.1.1.1"]


def test_detector_is_abstract():
    with pytest.raises(TypeError):
        Detector()
