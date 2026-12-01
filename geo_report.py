"""Rapport géographique : d'où viennent les échecs d'authentification ?

    python geo_report.py data/OpenSSH_2k.log --geo chemin/vers/GeoLite2-Country.mmdb
"""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # pas d'affichage : on écrit des fichiers
import matplotlib.pyplot as plt  # noqa: E402

from main import existing_file, positive_int  # noqa: E402
from ssh_guard.geo import CountryStats, GeoLocator, failures_by_country  # noqa: E402
from ssh_guard.parser import DEFAULT_YEAR, LogParser  # noqa: E402

ATTRIBUTION = ("Ce produit inclut des données GeoLite2 créées par MaxMind, "
               "disponibles sur https://www.maxmind.com.")


def output_dir(value: str) -> Path:
    path = Path(value)
    if path.exists() and not path.is_dir():
        raise argparse.ArgumentTypeError(f"{value} existe et n'est pas un dossier")
    return path


def plot_countries(stats: list[CountryStats], top: int, destination: Path) -> None:
    shown = stats[:top]
    labels = [f"{s.country} - {s.name}" if s.name != s.country else s.country for s in shown]
    fig, ax = plt.subplots(figsize=(8, 0.5 * len(shown) + 1.8))
    ax.barh(range(len(shown)), [s.failures for s in shown], color="#c0392b", edgecolor="black")
    ax.set_yticks(range(len(shown)), labels)
    ax.invert_yaxis()
    ax.set_xlabel("Échecs d'authentification (nombre)")
    ax.set_ylabel("Pays de l'adresse IP source")
    ax.set_title(f"Origine des échecs d'authentification (top {len(shown)} pays)")
    ax.grid(axis="x", alpha=0.3)
    fig.tight_layout()
    fig.savefig(destination, dpi=150)
    plt.close(fig)


def build_markdown(stats: list[CountryStats], top_ips: list[tuple[str, int, str]],
                   source: str, top: int) -> str:
    total = sum(s.failures for s in stats) or 1
    out = [
        "# Origine géographique des échecs d'authentification", "",
        f"- Fichier analysé : `{source}`",
        f"- Échecs d'authentification : {sum(s.failures for s in stats)}",
        f"- Pays distincts (hors adresses privées ou inconnues) : "
        f"{sum(1 for s in stats if s.country not in ('privée', '?'))}", "",
        f"## Top {top} pays", "",
        "| Pays | Nom | IP distinctes | Échecs | Part |",
        "|---|---|---|---|---|",
    ]
    out += [f"| {s.country} | {s.name} | {s.ips} | {s.failures} | {s.failures / total:.0%} |"
            for s in stats[:top]]
    out += ["", f"## Top {len(top_ips)} adresses IP", "", "| IP | Échecs | Pays |", "|---|---|---|"]
    out += [f"| {ip} | {n} | {country} |" for ip, n, country in top_ips]
    out += ["", "## Limites", "",
            "- La géolocalisation d'une IP est approximative (surtout au niveau de la ville) : "
            "elle indique où l'adresse est enregistrée, pas où se trouve l'attaquant.",
            "- VPN, proxys et machines compromises faussent le pays : un pays très présent "
            "n'est pas forcément la source réelle de l'attaque.",
            "- Un pays très représenté n'est pas une raison de bloquer tout le pays : "
            "des utilisateurs légitimes peuvent s'y trouver.",
            "", ATTRIBUTION, ""]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Rapport géographique des échecs SSH (GeoLite2).")
    ap.add_argument("logfile", type=existing_file)
    ap.add_argument("--geo", type=existing_file, required=True, metavar="BASE.mmdb",
                    help="base GeoLite2 (Country ou City) au format .mmdb")
    ap.add_argument("--year", type=positive_int, default=DEFAULT_YEAR)
    ap.add_argument("--top", type=positive_int, default=10, help="nombre de lignes (défaut : 10)")
    ap.add_argument("--output-dir", type=output_dir, default=Path("reports"))
    args = ap.parse_args(argv)

    entries = list(LogParser(args.logfile, year=args.year).parse())
    try:
        with GeoLocator(args.geo) as locator:
            stats = failures_by_country(entries, locator)
            per_ip = Counter(e.ip for e in entries if e.event_type.is_failure)
            top_ips = [(ip, n, locator.label(ip)) for ip, n in per_ip.most_common(args.top)]
    except (OSError, ValueError, RuntimeError) as exc:
        ap.error(f"base GeoLite2 illisible ({args.geo}) : {exc}")
    if not stats:
        ap.error("aucun échec d'authentification dans ce fichier")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    md = args.output_dir / "geo_report.md"
    md.write_text(build_markdown(stats, top_ips, args.logfile.name, args.top), encoding="utf-8")
    png = args.output_dir / "geo_countries.png"
    plot_countries(stats, args.top, png)
    print(f"Rapport géographique écrit : {md} et {png}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
