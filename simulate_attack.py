"""Simule une attaque par force brute en ajoutant des lignes à un fichier de log.

Sert à tester `main.py --follow` sans toucher aux vrais logs :
    python simulate_attack.py data/live_test.log --count 6 --delay 1
Les lignes ont l'heure actuelle ; l'IP par défaut est dans la plage réservée à la
documentation (203.0.113.0/24), elle n'appartient à personne.
"""
from __future__ import annotations

import argparse
import time
from datetime import datetime
from pathlib import Path

from main import positive_float, positive_int

# Mois écrits en dur : %b dépend de la langue du système (« déc. » en français).
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def make_line(now: datetime, ip: str, user: str) -> str:
    return (f"{_MONTHS[now.month - 1]} {now.day:2d} {now:%H:%M:%S} srv sshd[1]: "
            f"Failed password for {user} from {ip} port 22 ssh2\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Ajoute de faux échecs SSH à un fichier de test.")
    ap.add_argument("logfile", type=Path, help="fichier de test (créé s'il n'existe pas)")
    ap.add_argument("--count", type=positive_int, default=6, help="nombre de lignes (défaut : 6)")
    ap.add_argument("--delay", type=positive_float, default=1.0,
                    help="secondes entre deux lignes (défaut : 1.0)")
    ap.add_argument("--ip", default="203.0.113.50", help="IP simulée (défaut : 203.0.113.50)")
    ap.add_argument("--user", default="root", help="nom d'utilisateur (défaut : root)")
    args = ap.parse_args(argv)
    if not args.logfile.parent.is_dir():
        ap.error(f"dossier inexistant : {args.logfile.parent}")

    for i in range(args.count):
        with args.logfile.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(make_line(datetime.now(), args.ip, args.user))
        print(f"ligne {i + 1}/{args.count} écrite", flush=True)
        if i < args.count - 1:
            time.sleep(args.delay)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
