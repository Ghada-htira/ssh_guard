"""Tests du détecteur IsolationForest et de la comparaison."""
import random
from datetime import datetime, timedelta

import pytest

import compare
from ssh_guard.comparison import overlap, rule_ips, sweep
from ssh_guard.ml_detector import IsolationForestDetector, extract_profiles
from ssh_guard.models import EventType, LogEntry

T0 = datetime(2025, 12, 10, 6, 0, 0)
FAIL = EventType.FAILED_PASSWORD
INVALID = EventType.FAILED_PASSWORD_INVALID_USER


def ev(seconds, ip, user="root", kind=FAIL):
    return LogEntry(T0 + timedelta(seconds=seconds), ip, user, kind)


def synthetic(seed=0, benign=60):
    """Beaucoup d'IP discrètes (1 à 3 échecs) + 2 attaquants évidents."""
    rng = random.Random(seed)
    entries = []
    for i in range(benign):
        for _ in range(rng.randint(1, 3)):
            entries.append(ev(rng.randint(0, 20000), f"10.0.0.{i + 1}", user=rng.choice(["alice", "bob"])))
    for s in range(250):                                   # force brute : 250 échecs en 4 min
        entries.append(ev(s, "203.0.113.1", user="root"))
    for s in range(120):                                   # énumération : 120 noms distincts
        entries.append(ev(100 + s * 2, "203.0.113.2", user=f"user{s}", kind=INVALID))
    return sorted(entries, key=lambda e: e.timestamp)


def test_profile_features():
    entries = [ev(0, "1.1.1.1", "a"), ev(10, "1.1.1.1", "b", INVALID),
               ev(20, "1.1.1.1", "a"), ev(500, "1.1.1.1", "root", EventType.ACCEPTED)]
    p = extract_profiles(entries)["1.1.1.1"]
    assert (p.failures, p.distinct_users, p.events, p.accepted) == (3, 3, 4, 1)
    assert p.peak_per_min == 3
    assert p.vector()[3] == 500.0                         # durée en secondes
    assert p.vector()[5] == pytest.approx(1 / 3)          # part d'utilisateurs invalides


def test_peak_per_minute_uses_sliding_window():
    entries = [ev(s, "1.1.1.1") for s in (0, 30, 59, 200, 230)]
    assert extract_profiles(entries)["1.1.1.1"].peak_per_min == 3


def test_obvious_attackers_are_flagged():
    alerts = IsolationForestDetector(contamination=0.05).detect(synthetic())
    flagged = {a.ip for a in alerts}
    assert {"203.0.113.1", "203.0.113.2"} <= flagged
    assert all(a.rule == "ANOMALY_ML" for a in alerts)


def test_detector_is_deterministic():
    data = synthetic()
    first = IsolationForestDetector(0.1).detect(data)
    assert first == IsolationForestDetector(0.1).detect(data)


def test_too_few_ips_returns_nothing():
    assert IsolationForestDetector(min_ips=20).detect([ev(i, f"1.1.1.{i}") for i in range(1, 10)]) == []


def test_ips_without_failures_are_never_flagged():
    data = synthetic() + [ev(5, "192.0.2.9", kind=EventType.ACCEPTED)]
    assert "192.0.2.9" not in {a.ip for a in IsolationForestDetector(0.5).detect(data)}


@pytest.mark.parametrize("bad", [0, -0.1, 0.51, 1])
def test_invalid_contamination_rejected(bad):
    with pytest.raises(ValueError):
        IsolationForestDetector(contamination=bad)


def test_overlap_metrics():
    o = overlap({"a", "b", "c", "d"}, {"c", "d", "e"}, 0.1)
    assert (o.ml, o.rules, o.both) == (4, 3, 2)
    assert o.precision == 0.5 and o.recall == pytest.approx(2 / 3)
    assert o.jaccard == pytest.approx(2 / 5)


def test_overlap_empty_sets_do_not_divide_by_zero():
    o = overlap(set(), set(), 0.1)
    assert (o.precision, o.recall, o.jaccard) == (0.0, 0.0, 0.0)


def test_rules_and_model_agree_on_obvious_attackers():
    data = synthetic()
    rules = rule_ips(data)
    assert {"203.0.113.1", "203.0.113.2"} <= rules
    rows = sweep(data, rules, (0.05, 0.1))
    assert all(r.recall > 0 for r in rows)


def test_compare_cli_writes_report_and_plot(tmp_path):
    lines = []
    for e in synthetic():
        lines.append(f"{e.timestamp:%b %d %H:%M:%S} srv sshd[1]: Failed password for "
                     f"{'invalid user ' if e.event_type is INVALID else ''}{e.username} "
                     f"from {e.ip} port 22 ssh2\n")
    log = tmp_path / "auth.log"
    log.write_text("".join(lines), encoding="utf-8")
    out = tmp_path / "out"
    assert compare.main([str(log), "--output-dir", str(out)]) == 0
    assert "Comparaison" in (out / "comparison.md").read_text(encoding="utf-8")
    assert (out / "comparison.png").stat().st_size > 1000


@pytest.mark.parametrize("value", ["0", "0.6", "abc", "-1"])
def test_compare_cli_rejects_bad_contamination(tmp_path, value):
    log = tmp_path / "a.log"
    log.write_text("")
    with pytest.raises(SystemExit):
        compare.main([str(log), "--contamination", value])
