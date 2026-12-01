"""Détecteurs de comportements suspects.

Hypothèse commune : les entrées sont fournies dans l'ordre chronologique
(le DetectionEngine se charge de les trier en mode « fichier complet »).

Deux modes d'utilisation, avec la même logique interne :
- mode lot : `detect(entries)` analyse une séquence complète ;
- mode flux : `feed(entry)` traite un événement à la fois et retourne les
  nouvelles alertes ; `flush()` retourne celles encore en attente à la fin.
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


class StreamingDetector(Detector):
    """Détecteur à état, capable de traiter les événements un par un.

    `detect` est implémenté une seule fois ici, au-dessus de `feed` : le mode lot
    et le mode flux partagent donc exactement la même logique.
    """

    @abstractmethod
    def reset(self) -> None:
        """Efface tout l'état interne."""

    @abstractmethod
    def feed(self, entry: LogEntry) -> list[Alert]:
        """Traite un événement ; retourne les alertes nouvellement produites."""

    @abstractmethod
    def flush(self) -> list[Alert]:
        """Retourne les alertes encore en attente (fin de flux)."""

    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        self.reset()
        alerts: list[Alert] = []
        for entry in entries:
            alerts.extend(self.feed(entry))
        alerts.extend(self.flush())
        return alerts


@dataclass
class _Episode:
    """Période continue pendant laquelle une IP dépasse le seuil."""

    start: datetime
    end: datetime
    count: int
    escalated: bool = False   # alerte HIGH déjà émise (mode temps réel)


class BruteForceDetector(StreamingDetector):
    """Au moins `threshold` échecs depuis une même IP dans `window_minutes` minutes.

    Fenêtre glissante par IP avec une deque : chaque événement est ajouté puis
    retiré au plus une fois, soit un coût O(n) au total. La fenêtre est
    inclusive : deux événements espacés d'exactement T minutes sont dans la même
    fenêtre. Un épisode continu produit une seule alerte.

    Mode `realtime=True` (suivi en continu) : l'alerte est émise dès que le seuil
    est franchi, sans attendre la fin de l'épisode (qui, sur un flux, peut ne
    jamais être observée), puis une seconde fois si l'épisode atteint la
    sévérité HIGH. Au plus deux alertes par épisode.
    """

    RULE = "BRUTE_FORCE"

    def __init__(self, threshold: int = 5, window_minutes: int = 10,
                 realtime: bool = False) -> None:
        _require_positive("threshold", threshold)
        _require_positive("window_minutes", window_minutes)
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)
        self.realtime = realtime
        self.reset()

    def reset(self) -> None:
        self._windows: dict[str, deque[datetime]] = {}
        self._episodes: dict[str, _Episode] = {}

    def _build(self, ip: str, ep: _Episode) -> Alert:
        severity = Severity.HIGH if ep.count >= 3 * self.threshold else Severity.MEDIUM
        return Alert(
            severity, self.RULE, ip, ep.count, ep.start, ep.end,
            f"{ep.count} échecs d'authentification (seuil {self.threshold} "
            f"en {int(self.window.total_seconds() // 60)} min)",
        )

    def feed(self, entry: LogEntry) -> list[Alert]:
        if not entry.event_type.is_failure:
            return []
        ts, ip = entry.timestamp, entry.ip
        window = self._windows.setdefault(ip, deque())
        window.append(ts)
        while ts - window[0] > self.window:
            window.popleft()
        episode = self._episodes.get(ip)
        alerts: list[Alert] = []
        if len(window) >= self.threshold:
            if episode is None:
                episode = _Episode(window[0], ts, len(window))
                self._episodes[ip] = episode
                if self.realtime:
                    alert = self._build(ip, episode)
                    episode.escalated = alert.severity is Severity.HIGH
                    alerts.append(alert)
            else:
                episode.end = ts
                episode.count += 1
                if (self.realtime and not episode.escalated
                        and episode.count >= 3 * self.threshold):
                    episode.escalated = True
                    alerts.append(self._build(ip, episode))
        elif episode is not None:
            del self._episodes[ip]
            if not self.realtime:
                alerts.append(self._build(ip, episode))
        return alerts

    def flush(self) -> list[Alert]:
        if self.realtime:
            self._episodes.clear()   # déjà signalés au fil de l'eau
            return []
        alerts = [self._build(ip, ep) for ip, ep in self._episodes.items()]
        self._episodes.clear()
        return alerts


class UserEnumerationDetector(StreamingDetector):
    """Une même IP essaie au moins `min_users` noms d'utilisateurs distincts.

    Mode `realtime=True` : alerte dès que le K-ième nom distinct est vu, puis une
    seconde alerte si l'IP atteint 3 × K noms (sévérité HIGH).
    """

    RULE = "USER_ENUMERATION"
    _RELEVANT = (EventType.FAILED_PASSWORD, EventType.FAILED_PASSWORD_INVALID_USER,
                 EventType.INVALID_USER)

    def __init__(self, min_users: int = 5, realtime: bool = False) -> None:
        _require_positive("min_users", min_users)
        self.min_users = min_users
        self.realtime = realtime
        self.reset()

    def reset(self) -> None:
        self._users: dict[str, set[str]] = {}
        self._bounds: dict[str, list[datetime]] = {}   # ip -> [premier, dernier]
        self._events: dict[str, int] = {}
        self._alerted: dict[str, Severity] = {}        # sévérité déjà signalée (temps réel)

    def _build(self, ip: str) -> Alert:
        n = len(self._users[ip])
        severity = Severity.HIGH if n >= 3 * self.min_users else Severity.MEDIUM
        first, last = self._bounds[ip]
        return Alert(
            severity, self.RULE, ip, self._events[ip], first, last,
            f"{n} noms d'utilisateurs distincts essayés (seuil {self.min_users})",
        )

    def feed(self, entry: LogEntry) -> list[Alert]:
        if entry.event_type not in self._RELEVANT:
            return []
        ip = entry.ip
        self._users.setdefault(ip, set()).add(entry.username)
        span = self._bounds.setdefault(ip, [entry.timestamp, entry.timestamp])
        span[1] = entry.timestamp
        self._events[ip] = self._events.get(ip, 0) + 1
        if not self.realtime or len(self._users[ip]) < self.min_users:
            return []
        alert = self._build(ip)
        previous = self._alerted.get(ip)
        if previous is not None and alert.severity <= previous:
            return []
        self._alerted[ip] = alert.severity
        return [alert]

    def flush(self) -> list[Alert]:
        if self.realtime:
            return []
        return [self._build(ip) for ip, names in self._users.items()
                if len(names) >= self.min_users]


class CompromiseDetector(StreamingDetector):
    """Connexion réussie depuis une IP ayant enchaîné au moins `threshold`
    échecs dans les `window_minutes` minutes précédentes. Sévérité : CRITICAL.

    L'alerte est émise immédiatement dans les deux modes : `realtime` n'existe pas ici.
    """

    RULE = "POSSIBLE_COMPROMISE"

    def __init__(self, threshold: int = 5, window_minutes: int = 10) -> None:
        _require_positive("threshold", threshold)
        _require_positive("window_minutes", window_minutes)
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)
        self.reset()

    def reset(self) -> None:
        self._failures: dict[str, deque[datetime]] = {}

    def feed(self, entry: LogEntry) -> list[Alert]:
        ts, ip = entry.timestamp, entry.ip
        if entry.event_type.is_failure:
            self._failures.setdefault(ip, deque()).append(ts)
            return []
        if entry.event_type is not EventType.ACCEPTED:
            return []
        window = self._failures.get(ip)
        if not window:
            return []
        while window and ts - window[0] > self.window:
            window.popleft()
        if len(window) < self.threshold:
            return []
        alert = Alert(
            Severity.CRITICAL, self.RULE, ip, len(window), window[0], ts,
            f"Connexion réussie de '{entry.username}' après {len(window)} échecs "
            f"en {int(self.window.total_seconds() // 60)} min",
        )
        window.clear()   # évite de ré-alerter sur les mêmes échecs
        return [alert]

    def flush(self) -> list[Alert]:
        return []
