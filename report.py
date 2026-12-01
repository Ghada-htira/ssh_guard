"""Génère le rapport Markdown à partir d'un fichier de logs SSH.

Usage : python report.py data/OpenSSH_2k.log [--output-dir reports]
"""
from __future__ import annotations

import argparse
from datetime import datetime
from pathlib import Path

from main import existing_file, positive_int
from ssh_guard import analysis, plots
from ssh_guard.alerts import Alert, Severity
from ssh_guard.detectors import BruteForceDetector, CompromiseDetector, UserEnumerationDetector
from ssh_guard.engine import DetectionEngine
from ssh_guard.integrity import sha256_file
from ssh_guard.parser import DEFAULT_YEAR, LogParser

MAX_CELL = 60


def md_escape(value: object) -> str:
    """Neutralise le Markdown : les noms d'utilisateurs viennent de l'attaquant."""
    text = str(value).replace("\r", " ").replace("\n", " ")
    if len(text) > MAX_CELL:
        text = text[:MAX_CELL] + "…"
    for char in ("\\", "|", "`", "*", "_", "<", ">", "[", "]"):
        text = text.replace(char, "\\" + char)
    return text


def alerts_section(alerts: list[Alert]) -> str:
    if not alerts:
        return "Aucune alerte détectée.\n"
    lines: list[str] = []
    for severity in sorted(Severity, reverse=True):
        group = [a for a in alerts if a.severity is severity]
        if not group:
            continue
        lines += [f"### {severity.name} ({len(group)})", "",
                  "| Règle | IP | Événements | Début | Fin | Description |",
                  "|---|---|---|---|---|---|"]
        for a in group:
            lines.append(
                f"| {a.rule} | {md_escape(a.ip)} | {a.count} | {a.start:%d/%m %H:%M:%S} "
                f"| {a.end:%d/%m %H:%M:%S} | {md_escape(a.description)} |")
        lines.append("")
    return "\n".join(lines)


def series_table(series, key_label: str, value_label: str) -> str:
    lines = [f"| {key_label} | {value_label} |", "|---|---|"]
    lines += [f"| {md_escape(k)} | {v} |" for k, v in series.items()]
    return "\n".join(lines) + "\n"


def recommendations(df, alerts: list[Alert], top_users) -> str:
    flagged_ips = len({a.ip for a in alerts})
    fails = analysis.failures(df)
    root_share = (fails["username"] == "root").mean() * 100 if len(fails) else 0.0
    invalid = analysis.invalid_user_ratio(df) * 100
    worst = int(analysis.top_ips(df, 1).iloc[0]) if len(fails) else 0
    return f"""1. **Blocage automatique des adresses répétées (fail2ban ou équivalent).**
   {flagged_ips} adresses IP distinctes ont déclenché au moins une alerte, et la plus active
   totalise {worst} échecs d'authentification. Bannir une IP après N échecs
   (même seuil que la détection) coupe ces attaques automatisées à faible coût.
   Limite : une passerelle NAT partagée peut être bannie à tort (voir note critique).

2. **Authentification par clé uniquement (`PasswordAuthentication no`).**
   Toutes les attaques observées visent des mots de passe. Désactiver cette méthode
   les rend inopérantes, quel que soit le nombre d'essais, et supprime le risque
   de compromission par mot de passe faible.

3. **Désactiver la connexion root (`PermitRootLogin no`) et restreindre les comptes
   autorisés (`AllowUsers`).** Le compte « root » représente {root_share:.1f} % des
   échecs et {invalid:.1f} % des échecs visent des utilisateurs inexistants : les
   attaquants testent des listes de comptes courants. Ne laisser connectables que
   les comptes nécessaires réduit fortement la surface d'attaque.
"""


def build_report(log_path: Path, output_dir: Path, threshold: int, window: int,
                 users: int, year: int) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    parser = LogParser(log_path, year=year)
    entries = list(parser.parse())
    stats = parser.stats

    engine = DetectionEngine([
        BruteForceDetector(threshold, window),
        UserEnumerationDetector(users),
        CompromiseDetector(threshold, window),
    ])
    alerts = engine.run(entries)

    df = analysis.entries_to_dataframe(entries)
    top_ips = analysis.top_ips(df)
    hourly = analysis.hourly_distribution(df)
    top_users = analysis.top_usernames(df)
    invalid_ratio = analysis.invalid_user_ratio(df)

    plots.plot_top_ips(top_ips, output_dir / "top_ips.png")
    plots.plot_hourly(hourly, output_dir / "hourly.png")
    plots.plot_top_usernames(top_users, output_dir / "top_usernames.png")

    nb_fail = int(df["is_failure"].sum())
    nb_ok = int((df["event_type"] == "accepted").sum())
    nb_ips = df.loc[df["is_failure"], "ip"].nunique()
    counts = {s.name: sum(1 for a in alerts if a.severity is s) for s in Severity}

    content = f"""# Rapport d'analyse des logs SSH

## Intégrité des preuves

- Fichier analysé : `{log_path.name.replace(chr(96), '')}`
- SHA-256 : `{sha256_file(log_path)}`
- Date de l'analyse : {datetime.now():%Y-%m-%d %H:%M:%S}
- Année supposée pour les dates (absente des logs) : {year}

## Résumé chiffré

| Indicateur | Valeur |
|---|---|
| Lignes lues | {stats.lines_read} |
| Lignes reconnues | {stats.recognized} |
| Lignes ignorées | {stats.ignored} |
| Échecs d'authentification | {nb_fail} |
| Connexions réussies | {nb_ok} |
| Adresses IP distinctes (échecs) | {nb_ips} |
| Part d'échecs sur utilisateurs invalides | {invalid_ratio * 100:.1f} % |
| Alertes (CRITICAL / HIGH / MEDIUM / LOW) | {counts['CRITICAL']} / {counts['HIGH']} / {counts['MEDIUM']} / {counts['LOW']} |

Paramètres de détection : N = {threshold} échecs, T = {window} min, K = {users} utilisateurs.

## Alertes par sévérité

{alerts_section(alerts)}
## Analyse statistique

### Top 10 des adresses IP (échecs)

{series_table(top_ips, "Adresse IP", "Échecs")}
![Top des adresses IP](top_ips.png)

### Répartition horaire

![Répartition horaire](hourly.png)

### Noms d'utilisateurs les plus ciblés

{series_table(top_users, "Nom d'utilisateur", "Échecs")}
![Noms d'utilisateurs ciblés](top_usernames.png)

## Recommandations de remédiation

{recommendations(df, alerts, top_users)}"""
    out = output_dir / "report.md"
    out.write_text(content, encoding="utf-8")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Génère le rapport d'analyse SSH.")
    ap.add_argument("logfile", type=existing_file)
    ap.add_argument("--output-dir", type=Path, default=Path("reports"),
                    help="dossier de sortie (défaut : reports)")
    ap.add_argument("--threshold", type=positive_int, default=5)
    ap.add_argument("--window", type=positive_int, default=10)
    ap.add_argument("--users", type=positive_int, default=5)
    ap.add_argument("--year", type=positive_int, default=DEFAULT_YEAR)
    args = ap.parse_args(argv)
    out = build_report(args.logfile, args.output_dir, args.threshold,
                       args.window, args.users, args.year)
    print(f"Rapport généré : {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())