"""Comparaison entre les règles fixes et le détecteur IsolationForest.

ATTENTION : il n'existe pas de vérité terrain (on ne sait pas quelles IP sont
« vraiment » malveillantes). Les règles servent de RÉFÉRENCE, pas de vérité :
une IP signalée seulement par le modèle n'est pas forcément un faux positif,
et une IP signalée seulement par les règles n'est pas forcément un modèle raté.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Sequence

from .detectors import BruteForceDetector, CompromiseDetector, UserEnumerationDetector
from .engine import DetectionEngine
from .ml_detector import FEATURE_NAMES, IpProfile, IsolationForestDetector, extract_profiles
from .models import LogEntry


@dataclass(frozen=True)
class Overlap:
    """Recouvrement entre les IP du modèle et celles des règles."""

    contamination: float
    ml: int
    rules: int
    both: int
    precision: float   # part des IP du modèle aussi signalées par les règles
    recall: float      # part des IP des règles retrouvées par le modèle
    jaccard: float


def rule_ips(entries: Sequence[LogEntry], threshold: int = 5, window: int = 10,
             users: int = 5) -> set[str]:
    engine = DetectionEngine([BruteForceDetector(threshold, window),
                              UserEnumerationDetector(users),
                              CompromiseDetector(threshold, window)])
    return {a.ip for a in engine.run(entries)}


def ml_ips(entries: Sequence[LogEntry], contamination: float) -> set[str]:
    return {a.ip for a in IsolationForestDetector(contamination).detect(entries)}


def overlap(ml: set[str], rules: set[str], contamination: float) -> Overlap:
    both = len(ml & rules)
    union = len(ml | rules)
    return Overlap(
        contamination, len(ml), len(rules), both,
        both / len(ml) if ml else 0.0,
        both / len(rules) if rules else 0.0,
        both / union if union else 0.0,
    )


def sweep(entries: Sequence[LogEntry], rules: set[str],
          contaminations: Iterable[float]) -> list[Overlap]:
    """Recouvrement pour plusieurs valeurs de `contamination`."""
    return [overlap(ml_ips(entries, c), rules, c) for c in contaminations]


def _row(p: IpProfile) -> str:
    v = p.vector()
    return f"| {p.ip} | " + " | ".join(f"{x:g}" if i != 5 else f"{x:.2f}"
                                       for i, x in enumerate(v)) + " |"


def _profile_table(ips: Iterable[str], profiles: dict[str, IpProfile]) -> list[str]:
    ordered = sorted(ips, key=lambda ip: -profiles[ip].failures)
    if not ordered:
        return ["_Aucune._", ""]
    lines = ["| IP | " + " | ".join(FEATURE_NAMES) + " |",
             "|---|" + "---|" * len(FEATURE_NAMES)]
    lines += [_row(profiles[ip]) for ip in ordered]
    return lines + [""]


def build_markdown(entries: Sequence[LogEntry], rules: set[str], ml: set[str],
                   contamination: float, sweep_rows: Sequence[Overlap],
                   source: str, params: str) -> str:
    profiles = extract_profiles(entries)
    main = overlap(ml, rules, contamination)
    out = [
        "# Comparaison : règles fixes vs IsolationForest", "",
        f"- Fichier analysé : `{source}`",
        f"- Règles : {params}",
        f"- IsolationForest : contamination = {contamination}, "
        f"{len(profiles)} IP distinctes profilées", "",
        "> Pas de vérité terrain : les règles servent de référence, pas de vérité. "
        "Voir les limites en fin de document.", "",
        "## Résultat principal", "",
        f"| IP signalées par les règles | par le modèle | par les deux | précision | rappel | Jaccard |",
        "|---|---|---|---|---|---|",
        f"| {main.rules} | {main.ml} | {main.both} | {main.precision:.2f} | "
        f"{main.recall:.2f} | {main.jaccard:.2f} |", "",
        "## Influence de `contamination`", "",
        "| contamination | IP modèle | en commun | précision | rappel | Jaccard |",
        "|---|---|---|---|---|---|",
    ]
    out += [f"| {r.contamination} | {r.ml} | {r.both} | {r.precision:.2f} | "
            f"{r.recall:.2f} | {r.jaccard:.2f} |" for r in sweep_rows]
    out += ["", "## IP signalées par le modèle seulement", ""]
    out += _profile_table(ml - rules, profiles)
    out += ["## IP signalées par les règles seulement", ""]
    out += _profile_table(rules - ml, profiles)
    out += [
        "## Limites de la comparaison", "",
        "- `contamination` impose le NOMBRE d'IP signalées : le modèle en signale toujours "
        "à peu près cette proportion, même sans attaque. Les règles, elles, signalent 0 ou "
        "beaucoup selon les données.",
        "- Le modèle ne justifie pas sa décision ; une règle dit exactement quel seuil a été franchi.",
        "- Sur un jeu de 2 000 lignes, le nombre d'IP est faible : les résultats du modèle "
        "sont peu stables (voir la graine `random_state`).",
        "- Les deux approches voient les mêmes événements : une attaque très lente reste invisible aux deux.",
        "",
    ]
    return "\n".join(out)
