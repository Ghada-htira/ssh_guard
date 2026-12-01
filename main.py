"""Point d'entrée en ligne de commande."""
from __future__ import annotations

import argparse
from pathlib import Path

from ssh_guard.detectors import BruteForceDetector, CompromiseDetector, UserEnumerationDetector
from ssh_guard.engine import DetectionEngine
from ssh_guard.export import export_alerts_json
from ssh_guard.follow import follow_lines
from ssh_guard.live import append_alert_jsonl, format_alert, process_stream
from ssh_guard.parser import DEFAULT_YEAR, LogParser


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{value}' n'est pas un entier") from None
    if number <= 0:
        raise argparse.ArgumentTypeError("la valeur doit être strictement positive")
    return number


def positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{value}' n'est pas un nombre") from None
    if not 0 < number < float("inf"):   # rejette aussi nan et inf
        raise argparse.ArgumentTypeError("la valeur doit être strictement positive et finie")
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
    parser.add_argument("--geo", type=existing_file, default=None, metavar="BASE.mmdb",
                        help="base GeoLite2 hors ligne : ajoute le pays de chaque IP aux alertes")
    parser.add_argument("--json", type=output_file, default=None, metavar="FICHIER",
                        help="exporte les alertes au format JSON dans ce fichier (mode lot)")
    follow = parser.add_argument_group("suivi continu (équivalent de tail -f)")
    follow.add_argument("--follow", action="store_true",
                        help="suit le fichier en continu et affiche les alertes en temps réel "
                             "(Ctrl+C pour arrêter)")
    follow.add_argument("--from-start", action="store_true",
                        help="avec --follow : rejoue d'abord tout le contenu existant "
                             "(défaut : démarre à la fin du fichier)")
    follow.add_argument("--poll-interval", type=positive_float, default=1.0, metavar="SECONDES",
                        help="avec --follow : intervalle de scrutation (défaut : 1.0)")
    follow.add_argument("--alerts-log", type=output_file, default=None, metavar="FICHIER",
                        help="avec --follow : ajoute chaque alerte à ce fichier JSON Lines")
    return parser


def _country(locator, ip: str) -> str | None:
    return None if locator is None else locator.label(ip)


def run_batch(args: argparse.Namespace, log_parser: LogParser, engine: DetectionEngine,
              locator=None) -> None:
    alerts = engine.run(log_parser.parse())
    stats = log_parser.stats
    print(f"Lignes lues : {stats.lines_read} | reconnues : {stats.recognized} "
          f"| ignorées : {stats.ignored}")
    print(f"{len(alerts)} alerte(s)\n")
    for a in alerts:
        print(format_alert(a, _country(locator, a.ip)))
    if args.json is not None:
        out = export_alerts_json(alerts, args.json, source=args.logfile.name)
        print(f"\nAlertes exportées : {out}")


def run_follow(args: argparse.Namespace, log_parser: LogParser, engine: DetectionEngine,
               locator=None) -> None:
    def emit(alert) -> None:
        print(format_alert(alert, _country(locator, alert.ip)), flush=True)
        if args.alerts_log is not None:
            append_alert_jsonl(alert, args.alerts_log)

    origin = "depuis le début du fichier" if args.from_start else "à partir de maintenant"
    print(f"Suivi de {args.logfile} ({origin}). Ctrl+C pour arrêter.", flush=True)
    lines = follow_lines(args.logfile, from_start=args.from_start,
                         poll_interval=args.poll_interval)
    try:
        count = process_stream(lines, log_parser, engine, emit)
    except KeyboardInterrupt:
        count = None
        print("\nArrêt demandé.")
    finally:
        lines.close()
    stats = log_parser.stats
    summary = (f"Lignes lues : {stats.lines_read} | reconnues : {stats.recognized} "
               f"| ignorées : {stats.ignored}")
    print(summary if count is None else f"{summary} | alertes : {count}")


def main(argv: list[str] | None = None) -> int:
    arg_parser = build_arg_parser()
    args = arg_parser.parse_args(argv)
    if args.follow and args.json is not None:
        arg_parser.error("--json (export en fin d'analyse) est incompatible avec --follow ; "
                         "utilisez --alerts-log")
    if not args.follow and (args.from_start or args.alerts_log is not None):
        arg_parser.error("--from-start et --alerts-log nécessitent --follow")
    if args.alerts_log is not None and args.alerts_log.resolve() == args.logfile.resolve():
        arg_parser.error("--alerts-log ne peut pas être le fichier de logs analysé")

    realtime = args.follow
    log_parser = LogParser(args.logfile, year=args.year)
    engine = DetectionEngine([
        BruteForceDetector(args.threshold, args.window, realtime=realtime),
        UserEnumerationDetector(args.users, realtime=realtime),
        CompromiseDetector(args.threshold, args.window),
    ])
    locator = None
    if args.geo is not None:
        try:
            from ssh_guard.geo import GeoLocator   # import tardif : geoip2 reste optionnel
            locator = GeoLocator(args.geo)
        except ImportError:
            arg_parser.error("--geo nécessite le paquet geoip2 : pip install geoip2")
        except (OSError, ValueError, RuntimeError) as exc:
            arg_parser.error(f"base GeoLite2 illisible ({args.geo}) : {exc}")
    try:
        if args.follow:
            run_follow(args, log_parser, engine, locator)
        else:
            run_batch(args, log_parser, engine, locator)
    finally:
        if locator is not None:
            locator.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
