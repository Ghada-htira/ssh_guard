"""Compare les règles fixes et IsolationForest : python compare.py data/OpenSSH_2k.log"""
from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # pas d'affichage : on écrit des fichiers
import matplotlib.pyplot as plt  # noqa: E402

from main import existing_file, positive_int  # noqa: E402
from ssh_guard.comparison import build_markdown, ml_ips, rule_ips, sweep  # noqa: E402
from ssh_guard.ml_detector import extract_profiles  # noqa: E402
from ssh_guard.parser import DEFAULT_YEAR, LogParser  # noqa: E402


def contamination_value(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{value}' n'est pas un nombre") from None
    if not 0 < number <= 0.5:
        raise argparse.ArgumentTypeError("contamination doit être dans ]0, 0.5]")
    return number


def output_dir(value: str) -> Path:
    path = Path(value)
    if path.exists() and not path.is_dir():
        raise argparse.ArgumentTypeError(f"{value} existe et n'est pas un dossier")
    return path


def plot(entries, rules, ml, destination: Path) -> None:
    profiles = extract_profiles(entries)
    # « Aucun » en premier et plus gros : les IP signalées restent visibles par-dessus
    groups = [("Aucun", set(profiles) - rules - ml, "#bdc3c7", 110),
              ("Modèle seulement", ml - rules, "#2980b9", 60),
              ("Règles seulement", rules - ml, "#e67e22", 60),
              ("Les deux", rules & ml, "#c0392b", 60)]
    fig, ax = plt.subplots(figsize=(8, 5))
    for label, ips, color, size in groups:
        if ips:
            ax.scatter([profiles[i].failures for i in ips],
                       [profiles[i].distinct_users for i in ips],
                       label=f"{label} ({len(ips)})", color=color, s=size, alpha=0.9, edgecolors="black")
    ax.set_xscale("symlog")
    ax.set_yscale("symlog")
    ax.set_xlabel("Échecs d'authentification par IP (échelle symlog)")
    ax.set_ylabel("Noms d'utilisateurs distincts par IP (échelle symlog)")
    ax.set_title("Règles fixes vs IsolationForest : une IP = un point")
    ax.legend()
    ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(destination, dpi=150)
    plt.close(fig)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compare règles fixes et IsolationForest.")
    ap.add_argument("logfile", type=existing_file)
    ap.add_argument("--contamination", type=contamination_value, default=0.05,
                    help="part d'IP supposées atypiques, dans ]0, 0.5] (défaut : 0.05)")
    ap.add_argument("--threshold", type=positive_int, default=5)
    ap.add_argument("--window", type=positive_int, default=10)
    ap.add_argument("--users", type=positive_int, default=5)
    ap.add_argument("--year", type=positive_int, default=DEFAULT_YEAR)
    ap.add_argument("--output-dir", type=output_dir, default=Path("reports"))
    args = ap.parse_args(argv)

    entries = list(LogParser(args.logfile, year=args.year).parse())
    rules = rule_ips(entries, args.threshold, args.window, args.users)
    ml = ml_ips(entries, args.contamination)
    rows = sweep(entries, rules, (0.02, 0.05, 0.1, 0.2))

    args.output_dir.mkdir(parents=True, exist_ok=True)
    params = f"N={args.threshold}, T={args.window} min, K={args.users}"
    report = build_markdown(entries, rules, ml, args.contamination, rows,
                            args.logfile.name, params)
    md_path = args.output_dir / "comparison.md"
    md_path.write_text(report, encoding="utf-8")
    png_path = args.output_dir / "comparison.png"
    plot(entries, rules, ml, png_path)
    print(f"Règles : {len(rules)} IP | modèle : {len(ml)} IP | en commun : {len(rules & ml)}")
    print(f"Comparaison écrite : {md_path} et {png_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
