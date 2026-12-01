"""Détecteur statistique : IsolationForest appliqué à un profil par adresse IP.

Contrairement aux règles fixes (seuils N, T, K choisis à la main), le modèle
apprend à quoi ressemble un comportement « courant » dans le jeu de données et
signale les IP dont le profil s'en écarte. Il est non supervisé : il n'a besoin
d'aucune étiquette, mais il ne sait pas dire POURQUOI une IP est atypique.

scikit-learn est importé ici seulement : le reste du projet reste utilisable sans.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable

import numpy as np
from sklearn.ensemble import IsolationForest

from .alerts import Alert, Severity
from .detectors import Detector
from .models import EventType, LogEntry

FEATURE_NAMES = ("failures", "distinct_users", "events", "duration_s",
                 "peak_per_min", "invalid_ratio", "accepted")

_PEAK_WINDOW = timedelta(minutes=1)


@dataclass
class IpProfile:
    """Résumé du comportement d'une adresse IP sur toute la période."""

    ip: str
    first: datetime
    last: datetime
    failures: int = 0
    invalid_failures: int = 0
    events: int = 0
    accepted: int = 0
    peak_per_min: int = 0
    users: set[str] | None = None

    @property
    def distinct_users(self) -> int:
        return len(self.users or ())

    def vector(self) -> list[float]:
        """Vecteur de caractéristiques, dans l'ordre de FEATURE_NAMES."""
        return [
            float(self.failures),
            float(self.distinct_users),
            float(self.events),
            (self.last - self.first).total_seconds(),
            float(self.peak_per_min),
            self.invalid_failures / self.failures if self.failures else 0.0,
            1.0 if self.accepted else 0.0,
        ]


def extract_profiles(entries: Iterable[LogEntry]) -> dict[str, IpProfile]:
    """Construit un profil par IP en un seul passage (fenêtre de 1 min avec deque)."""
    profiles: dict[str, IpProfile] = {}
    recent: dict[str, deque[datetime]] = {}
    for entry in sorted(entries, key=lambda e: e.timestamp):
        profile = profiles.get(entry.ip)
        if profile is None:
            profile = profiles[entry.ip] = IpProfile(entry.ip, entry.timestamp, entry.timestamp, users=set())
            recent[entry.ip] = deque()
        profile.last = entry.timestamp
        profile.events += 1
        profile.users.add(entry.username)  # type: ignore[union-attr]
        if entry.event_type is EventType.ACCEPTED:
            profile.accepted += 1
        if entry.event_type.is_failure:
            profile.failures += 1
            if entry.event_type is EventType.FAILED_PASSWORD_INVALID_USER:
                profile.invalid_failures += 1
            window = recent[entry.ip]
            window.append(entry.timestamp)
            while entry.timestamp - window[0] > _PEAK_WINDOW:
                window.popleft()
            profile.peak_per_min = max(profile.peak_per_min, len(window))
    return profiles


class IsolationForestDetector(Detector):
    """Signale les IP dont le profil est statistiquement atypique.

    - `contamination` : part des IP supposées atypiques (défaut 0.05 = 5 %). C'est
      LE réglage clé : il fixe combien d'IP seront signalées, quel que soit le
      niveau réel de menace (voir la note critique).
    - `min_ips` : en dessous, le modèle n'a pas assez de données pour être fiable
      et ne retourne rien.
    - Les IP sans aucun échec ne sont jamais signalées (rien de suspect pour une
      détection de force brute).
    - `random_state` fixe la graine : mêmes données, mêmes résultats.
    """

    RULE = "ANOMALY_ML"

    def __init__(self, contamination: float = 0.05, min_ips: int = 20,
                 n_estimators: int = 200, random_state: int = 42) -> None:
        if not 0 < contamination <= 0.5:
            raise ValueError(f"contamination doit être dans ]0, 0.5] (reçu : {contamination})")
        if min_ips < 2:
            raise ValueError("min_ips doit être au moins 2")
        self.contamination = contamination
        self.min_ips = min_ips
        self.n_estimators = n_estimators
        self.random_state = random_state

    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        profiles = list(extract_profiles(entries).values())
        if len(profiles) < self.min_ips:
            return []
        matrix = np.array([p.vector() for p in profiles])
        model = IsolationForest(n_estimators=self.n_estimators,
                                contamination=self.contamination,
                                random_state=self.random_state)
        labels = model.fit_predict(matrix)
        scores = model.score_samples(matrix)       # plus bas = plus atypique
        alerts = []
        for profile, label, score in zip(profiles, labels, scores):
            if label != -1 or profile.failures == 0:
                continue
            alerts.append(Alert(
                Severity.MEDIUM, self.RULE, profile.ip, profile.failures,
                profile.first, profile.last,
                f"Profil atypique (score {score:.3f}) : {profile.failures} échecs, "
                f"{profile.distinct_users} noms d'utilisateurs, pic {profile.peak_per_min}/min",
            ))
        return sorted(alerts, key=lambda a: -a.count)
