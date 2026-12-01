"""Analyse statistique des événements avec pandas."""
from __future__ import annotations

from typing import Iterable

import pandas as pd

from .models import EventType, LogEntry

COLUMNS = ["timestamp", "ip", "username", "event_type", "is_failure"]


def entries_to_dataframe(entries: Iterable[LogEntry]) -> pd.DataFrame:
    """Convertit les LogEntry en DataFrame (une ligne par événement)."""
    rows = [
        (e.timestamp, e.ip, e.username, e.event_type.value, e.event_type.is_failure)
        for e in entries
    ]
    df = pd.DataFrame(rows, columns=COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df


def failures(df: pd.DataFrame) -> pd.DataFrame:
    """Sous-ensemble des échecs d'authentification."""
    return df[df["is_failure"]]


def top_ips(df: pd.DataFrame, n: int = 10) -> pd.Series:
    """Top n des IP par nombre d'échecs d'authentification."""
    return failures(df)["ip"].value_counts().head(n)


def hourly_distribution(df: pd.DataFrame) -> pd.Series:
    """Nombre d'échecs par heure de la journée (0-23, heures vides = 0)."""
    counts = failures(df)["timestamp"].dt.hour.value_counts()
    return counts.reindex(range(24), fill_value=0).sort_index()


def top_usernames(df: pd.DataFrame, n: int = 10) -> pd.Series:
    """Noms d'utilisateurs les plus ciblés (échecs uniquement)."""
    return failures(df)["username"].value_counts().head(n)


def invalid_user_ratio(df: pd.DataFrame) -> float:
    """Part des échecs visant un utilisateur invalide (entre 0 et 1)."""
    fails = failures(df)
    if fails.empty:
        return 0.0
    invalid = (fails["event_type"] == EventType.FAILED_PASSWORD_INVALID_USER.value).sum()
    return float(invalid / len(fails))
