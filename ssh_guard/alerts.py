"""Modèle d'alerte et niveaux de sévérité."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum


class Severity(IntEnum):
    """Niveaux de sévérité ; l'ordre numérique permet le tri."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True, slots=True)
class Alert:
    """Alerte produite par un détecteur."""

    severity: Severity
    rule: str
    ip: str
    count: int
    start: datetime
    end: datetime
    description: str
