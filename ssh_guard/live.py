"""Traitement et affichage des alertes en temps réel."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Callable, Iterable

from .alerts import Alert
from .engine import DetectionEngine
from .export import alert_to_dict
from .parser import LogParser


def format_alert(alert: Alert, country: str | None = None) -> str:
    """Ligne d'affichage d'une alerte (mode lot et mode suivi).

    `country` (code pays, « privée » ou « ? ») est ajouté en fin de ligne quand la
    géolocalisation est activée.
    """
    line = (f"[{alert.severity.name:<8}] {alert.rule:<19} {alert.ip:<15} "
            f"{alert.start:%d/%m %H:%M:%S} -> {alert.end:%H:%M:%S}  "
            f"n={alert.count}  {alert.description}")
    return line if country is None else f"{line}  [{country}]"


def append_alert_jsonl(alert: Alert, path: Path) -> None:
    """Ajoute une alerte au format JSON Lines (un objet JSON par ligne).

    Ouverture / fermeture à chaque alerte : rien n'est perdu si le programme est
    interrompu, et les alertes sont rares par rapport aux lignes de log.
    """
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(alert_to_dict(alert), ensure_ascii=False) + "\n")


def process_stream(
    lines: Iterable[str],
    parser: LogParser,
    engine: DetectionEngine,
    emit: Callable[[Alert], None],
) -> int:
    """Analyse un flux de lignes et appelle `emit` pour chaque alerte dès qu'elle apparaît.

    Retourne le nombre d'alertes émises. Les compteurs sont dans `parser.stats`.
    """
    engine.start_stream()
    count = 0
    for entry in parser.parse_lines(lines):
        for alert in engine.feed(entry):
            emit(alert)
            count += 1
    for alert in engine.flush():
        emit(alert)
        count += 1
    return count
