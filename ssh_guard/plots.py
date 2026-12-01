"""Graphiques matplotlib enregistrés en fichiers image."""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # pas d'interface graphique : rendu direct en fichier
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402


def _save(fig, path: Path) -> Path:
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


def plot_top_ips(series: pd.Series, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(8, 5))
    ordered = series.sort_values()
    ax.barh(ordered.index, ordered.values, color="#c0392b")
    ax.set_title("Top des adresses IP par échecs d'authentification")
    ax.set_xlabel("Nombre d'échecs d'authentification")
    ax.set_ylabel("Adresse IP source")
    return _save(fig, path)


def plot_hourly(series: pd.Series, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar(series.index, series.values, color="#2980b9")
    ax.set_title("Répartition horaire des échecs d'authentification")
    ax.set_xlabel("Heure de la journée (0-23 h)")
    ax.set_ylabel("Nombre d'échecs")
    ax.set_xticks(range(0, 24, 2))
    return _save(fig, path)


def plot_top_usernames(series: pd.Series, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(8, 5))
    ordered = series.sort_values()
    ax.barh(ordered.index.astype(str), ordered.values, color="#27ae60")
    ax.set_title("Noms d'utilisateurs les plus ciblés")
    ax.set_xlabel("Nombre d'échecs d'authentification")
    ax.set_ylabel("Nom d'utilisateur essayé")
    return _save(fig, path)
