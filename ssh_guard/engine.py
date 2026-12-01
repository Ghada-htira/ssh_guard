"""Orchestration des détecteurs."""
from __future__ import annotations

from typing import Iterable, Sequence

from .alerts import Alert
from .detectors import Detector, StreamingDetector
from .models import LogEntry


class DetectionEngine:
    """Exécute plusieurs détecteurs et agrège leurs alertes.

    Mode lot (`run`) : les entrées (uniquement les lignes reconnues, bien moins
    nombreuses que les lignes brutes) sont matérialisées une fois et triées par
    date, car plusieurs détecteurs doivent les parcourir.

    Mode flux (`start_stream`, `feed`, `flush`) : un événement à la fois, sans tri
    ni matérialisation. Les événements doivent arriver dans l'ordre chronologique,
    ce qui est le cas d'un fichier de log que l'on suit en continu.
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

    def _streaming(self) -> list[StreamingDetector]:
        bad = [type(d).__name__ for d in self.detectors if not isinstance(d, StreamingDetector)]
        if bad:
            raise TypeError(f"détecteur(s) sans mode flux : {', '.join(bad)}")
        return self.detectors  # type: ignore[return-value]

    def start_stream(self) -> None:
        """Prépare le mode flux : vérifie les détecteurs et remet leur état à zéro."""
        for detector in self._streaming():
            detector.reset()

    def feed(self, entry: LogEntry) -> list[Alert]:
        """Traite un événement ; retourne les nouvelles alertes (plus sévères d'abord)."""
        alerts: list[Alert] = []
        for detector in self._streaming():
            alerts.extend(detector.feed(entry))
        return sorted(alerts, key=lambda a: -int(a.severity))

    def flush(self) -> list[Alert]:
        """Fin de flux : alertes encore en attente, triées comme dans `run`."""
        alerts: list[Alert] = []
        for detector in self._streaming():
            alerts.extend(detector.flush())
        return sorted(alerts, key=lambda a: (-int(a.severity), a.start))
