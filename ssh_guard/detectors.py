"""Détecteurs de comportements suspects.

Hypothèse commune : les entrées sont fournies dans l'ordre chronologique
(le DetectionEngine se charge de les trier).
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable

from .alerts import Alert, Severity
from .models import EventType, LogEntry


def _require_positive(name: str, value: int) -> None:
    if value <= 0:
        raise ValueError(f"{name} doit être strictement positif (reçu : {value})")


class Detector(ABC):
    """Interface commune à tous les détecteurs."""

    @abstractmethod
    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        """Analyse les événements et retourne la liste des alertes."""


@dataclass
class _Episode:
    """Période continue pendant laquelle une IP dépasse le seuil."""

    start: datetime
    end: datetime
    count: int


class BruteForceDetector(Detector):
    """Au moins `threshold` échecs depuis une même IP dans `window_minutes` minutes.

    Fenêtre glissante par IP avec une deque : chaque événement est ajouté puis
    retiré au plus une fois, soit un coût O(n) au total. La fenêtre est
    inclusive : deux événements espacés d'exactement T minutes sont dans la même
    fenêtre. Un épisode continu produit une seule alerte.
    """

    RULE = "BRUTE_FORCE"

    def __init__(self, threshold: int = 5, window_minutes: int = 10) -> None:
        _require_positive("threshold", threshold)
        _require_positive("window_minutes", window_minutes)
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)

    def _build(self, ip: str, ep: _Episode) -> Alert:
        severity = Severity.HIGH if ep.count >= 3 * self.threshold else Severity.MEDIUM
        return Alert(
            severity, self.RULE, ip, ep.count, ep.start, ep.end,
            f"{ep.count} échecs d'authentification (seuil {self.threshold} "
            f"en {int(self.window.total_seconds() // 60)} min)",
        )

    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        windows: dict[str, deque[datetime]] = {}
        episodes: dict[str, _Episode] = {}
        alerts: list[Alert] = []
        for entry in entries:
            if not entry.event_type.is_failure:
                continue
            ts, ip = entry.timestamp, entry.ip
            window = windows.setdefault(ip, deque())
            window.append(ts)
            while ts - window[0] > self.window:
                window.popleft()
            episode = episodes.get(ip)
            if len(window) >= self.threshold:
                if episode is None:
                    episodes[ip] = _Episode(window[0], ts, len(window))
                else:
                    episode.end = ts
                    episode.count += 1
            elif episode is not None:
                alerts.append(self._build(ip, episode))
                del episodes[ip]
        alerts.extend(self._build(ip, ep) for ip, ep in episodes.items())
        return alerts


class UserEnumerationDetector(Detector):
    """Une même IP essaie au moins `min_users` noms d'utilisateurs distincts."""

    RULE = "USER_ENUMERATION"
    _RELEVANT = (EventType.FAILED_PASSWORD, EventType.FAILED_PASSWORD_INVALID_USER,
                 EventType.INVALID_USER)

    def __init__(self, min_users: int = 5) -> None:
        _require_positive("min_users", min_users)
        self.min_users = min_users

    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        users: dict[str, set[str]] = {}
        bounds: dict[str, list[datetime]] = {}   # ip -> [premier, dernier]
        events: dict[str, int] = {}
        for entry in entries:
            if entry.event_type not in self._RELEVANT:
                continue
            ip = entry.ip
            users.setdefault(ip, set()).add(entry.username)
            span = bounds.setdefault(ip, [entry.timestamp, entry.timestamp])
            span[1] = entry.timestamp
            events[ip] = events.get(ip, 0) + 1
        alerts = []
        for ip, names in users.items():
            if len(names) >= self.min_users:
                severity = Severity.HIGH if len(names) >= 3 * self.min_users else Severity.MEDIUM
                alerts.append(Alert(
                    severity, self.RULE, ip, events[ip], bounds[ip][0], bounds[ip][1],
                    f"{len(names)} noms d'utilisateurs distincts essayés (seuil {self.min_users})",
                ))
        return alerts


class CompromiseDetector(Detector):
    """Connexion réussie depuis une IP ayant enchaîné au moins `threshold`
    échecs dans les `window_minutes` minutes précédentes. Sévérité : CRITICAL."""

    RULE = "POSSIBLE_COMPROMISE"

    def __init__(self, threshold: int = 5, window_minutes: int = 10) -> None:
        _require_positive("threshold", threshold)
        _require_positive("window_minutes", window_minutes)
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)

    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        failures: dict[str, deque[datetime]] = {}
        alerts: list[Alert] = []
        for entry in entries:
            ts, ip = entry.timestamp, entry.ip
            if entry.event_type.is_failure:
                failures.setdefault(ip, deque()).append(ts)
                continue
            if entry.event_type is not EventType.ACCEPTED:
                continue
            window = failures.get(ip)
            if not window:
                continue
            while window and ts - window[0] > self.window:
                window.popleft()
            if len(window) >= self.threshold:
                alerts.append(Alert(
                    Severity.CRITICAL, self.RULE, ip, len(window), window[0], ts,
                    f"Connexion réussie de '{entry.username}' après {len(window)} échecs "
                    f"en {int(self.window.total_seconds() // 60)} min",
                ))
                window.clear()   # évite de ré-alerter sur les mêmes échecs
        return alerts
