"""Orchestration des détecteurs."""
from __future__ import annotations

from typing import Iterable, Sequence

from .alerts import Alert
from .detectors import Detector
from .models import LogEntry


class DetectionEngine:
    """Exécute plusieurs détecteurs et agrège leurs alertes.

    Les entrées (uniquement les lignes reconnues, bien moins nombreuses que les
    lignes brutes) sont matérialisées une fois et triées par date, car plusieurs
    détecteurs doivent les parcourir.
    """

    def __init__(self, detectors: Sequence[Detector]) -> None:
        self.detectors = list(detectors)

    def run(self, entries: Iterable[LogEntry]) -> list[Alert]:
        ordered = sorted(entries, key=lambda e: e.timestamp)
        alerts: list[Alert] = []
        for detector in self.detectors:
            alerts.extend(detector.detect(ordered))
        # sévérité décroissante, puis date de début croissante
        return sorted(alerts, key=lambda a: (-int(a.severity), a.start))
