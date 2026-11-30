"""Point d'entrée en ligne de commande."""
from __future__ import annotations

import argparse
from pathlib import Path

from ssh_guard.detectors import BruteForceDetector, CompromiseDetector, UserEnumerationDetector
from ssh_guard.engine import DetectionEngine
from ssh_guard.export import export_alerts_json
from ssh_guard.parser import DEFAULT_YEAR, LogParser


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{value}' n'est pas un entier") from None
    if number <= 0:
        raise argparse.ArgumentTypeError("la valeur doit être strictement positive")
    return number


def existing_file(value: str) -> Path:
    path = Path(value)
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"fichier introuvable : {value}")
    return path


def output_file(value: str) -> Path:
    path = Path(value)
    if path.is_dir():
        raise argparse.ArgumentTypeError(f"{value} est un dossier, pas un fichier")
    if not path.parent.is_dir():
        raise argparse.ArgumentTypeError(f"dossier inexistant : {path.parent}")
    return path


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Détection de force brute dans des logs SSH.")
    parser.add_argument("logfile", type=existing_file, help="fichier de logs sshd à analyser")
    parser.add_argument("--threshold", type=positive_int, default=5,
                        help="N : nombre d'échecs déclenchant une alerte (défaut : 5)")
    parser.add_argument("--window", type=positive_int, default=10,
                        help="T : taille de la fenêtre glissante en minutes (défaut : 10)")
    parser.add_argument("--users", type=positive_int, default=5,
                        help="K : nombre de noms d'utilisateurs distincts (défaut : 5)")
    parser.add_argument("--year", type=positive_int, default=DEFAULT_YEAR,
                        help=f"année des logs, absente du format syslog (défaut : {DEFAULT_YEAR})")
    parser.add_argument("--json", type=output_file, default=None, metavar="FICHIER",
                        help="exporte les alertes au format JSON dans ce fichier")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    log_parser = LogParser(args.logfile, year=args.year)
    engine = DetectionEngine([
        BruteForceDetector(args.threshold, args.window),
        UserEnumerationDetector(args.users),
        CompromiseDetector(args.threshold, args.window),
    ])
    alerts = engine.run(log_parser.parse())
    stats = log_parser.stats
    print(f"Lignes lues : {stats.lines_read} | reconnues : {stats.recognized} "
          f"| ignorées : {stats.ignored}")
    print(f"{len(alerts)} alerte(s)\n")
    for a in alerts:
        print(f"[{a.severity.name:<8}] {a.rule:<19} {a.ip:<15} "
              f"{a.start:%d/%m %H:%M:%S} -> {a.end:%H:%M:%S}  n={a.count}  {a.description}")
    if args.json is not None:
        out = export_alerts_json(alerts, args.json, source=args.logfile.name)
        print(f"\nAlertes exportées : {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
