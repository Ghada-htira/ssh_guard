"""Modèles de données : type d'événement et entrée de log."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class EventType(Enum):
    """Types d'événements d'authentification reconnus."""

    # FAILED_PASSWORD : utilisateur existant ; ..._INVALID_USER : utilisateur inexistant.
    # Les valeurs ci-dessous sont des étiquettes d'événements, pas des mots de passe :
    # bandit B105 est un faux positif (déclenché par le mot « password » dans le nom).
    FAILED_PASSWORD = "failed_password"  # nosec B105
    FAILED_PASSWORD_INVALID_USER = "failed_password_invalid"  # nosec B105
    ACCEPTED = "accepted"                                    # connexion réussie
    INVALID_USER = "invalid_user"                            # "Invalid user X from IP"
    MAX_AUTH_EXCEEDED = "max_auth_exceeded"                  # trop d'essais dans une session

    @property
    def is_failure(self) -> bool:
        """Vrai pour les événements qui comptent comme un échec d'authentification.

        INVALID_USER est exclu : cette ligne accompagne souvent un
        "Failed password for invalid user", ce qui doublerait le comptage.
        """
        return self in (EventType.FAILED_PASSWORD, EventType.FAILED_PASSWORD_INVALID_USER)


@dataclass(frozen=True, slots=True)
class LogEntry:
    """Une ligne de log d'authentification, immuable."""

    timestamp: datetime
    ip: str
    username: str
    event_type: EventType
    line_number: int = 0