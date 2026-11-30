# ssh_guard : détection de force brute dans des logs SSH

Outil Python **défensif** qui analyse des journaux d'authentification `sshd`
(jeu public [Loghub SSH](https://github.com/logpai/loghub)), détecte les
tentatives d'intrusion et produit un rapport exploitable par une équipe de sécurité.
Aucune connexion réseau n'est nécessaire.

## Prérequis

- Python 3.10 ou plus récent
- Un fichier de logs sshd (par exemple `OpenSSH_2k.log`, dossier `SSH` du dépôt Loghub),
  à placer dans `data/`

## Installation

```bash
python -m venv .venv
# Windows (PowerShell) : .venv\Scripts\Activate.ps1
# macOS / Linux        : source .venv/bin/activate
pip install -r requirements.txt
```

## Utilisation

Détection en ligne de commande :

```bash
python main.py data/OpenSSH_2k.log
python main.py data/OpenSSH_2k.log --threshold 3 --window 5 --users 4
```

| Option | Rôle | Défaut |
|---|---|---|
| `--threshold` | N : échecs depuis une même IP déclenchant une alerte | 5 |
| `--window` | T : fenêtre glissante, en minutes | 10 |
| `--users` | K : noms d'utilisateurs distincts essayés par une même IP | 5 |
| `--year` | année des logs (absente du format syslog) | 2025 |
| `--json` | exporte les alertes au format JSON dans le fichier indiqué | (désactivé) |

Génération du rapport (Markdown + graphiques) dans `reports/` :

```bash
python report.py data/OpenSSH_2k.log
```

Le rapport contient le résumé chiffré, l'empreinte SHA-256 du fichier analysé, la date
d'analyse, les alertes classées par sévérité, trois graphiques et trois recommandations.

## Tests et audit

```bash
pytest
bandit -r ssh_guard main.py report.py -f txt -o bandit_report.txt
```

Le résultat de `bandit` est conservé dans `bandit_report.txt` et `bandit_report.json`.
Les tests sont exclus de l'audit (les `assert` de pytest déclenchent l'alerte B101).
Deux alertes B105 (faux positifs sur les étiquettes de l'énumération `EventType`)
sont justifiées par `# nosec B105` dans `ssh_guard/models.py`.

## Structure

```
ssh_guard/
├── ssh_guard/
│   ├── models.py       EventType, LogEntry
│   ├── parser.py       LogParser (générateur, regex, compteurs)
│   ├── alerts.py       Severity, Alert
│   ├── detectors.py    Detector (ABC), BruteForce / UserEnumeration / Compromise
│   ├── engine.py       DetectionEngine
│   ├── analysis.py     statistiques pandas
│   ├── plots.py        graphiques matplotlib
│   └── integrity.py    SHA-256 par blocs
├── tests/              tests pytest
├── docs/analyse_critique.md
├── main.py             détection (CLI)
└── report.py           génération du rapport
```

## Choix de conception

- **Année manquante.** Les logs syslog n'indiquent pas l'année : 2025 est utilisée par
  défaut (`--year` pour la changer). Seuls les écarts de temps comptent pour la détection ;
  des logs à cheval sur deux années seraient mal ordonnés.
- **Types d'événements.** Échec de mot de passe (utilisateur existant ou invalide),
  connexion réussie, `Invalid user` et `maximum authentication attempts exceeded`.
  Les échos PAM et les lignes `input_userauth_request` sont ignorés pour ne pas
  compter deux fois le même échec.
- **Fenêtre glissante.** Une `deque` par IP : coût linéaire. La fenêtre est inclusive
  (deux événements espacés d'exactement T minutes comptent ensemble).
- **Lecture en flux.** Le fichier est lu ligne par ligne par un générateur ; seuls les
  événements reconnus sont ensuite gardés en mémoire.
- **Sécurité.** Pas de `eval`, `exec` ni `subprocess`, aucun secret ni chemin en dur,
  arguments validés, noms d'utilisateurs neutralisés dans le rapport Markdown.

Voir `docs/analyse_critique.md` pour les seuils, les faux positifs et négatifs, et les limites.