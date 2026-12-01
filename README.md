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
| `--follow` | suit le fichier en continu, alertes en temps réel | (désactivé) |
| `--from-start` | avec --follow : rejoue d'abord le contenu existant | (désactivé) |
| `--poll-interval` | avec --follow : intervalle de scrutation en secondes | 1.0 |
| `--alerts-log` | avec --follow : ajoute chaque alerte à un fichier JSON Lines | (désactivé) |

Génération du rapport (Markdown + graphiques) dans `reports/` :

```bash
python report.py data/OpenSSH_2k.log
```

Le rapport contient le résumé chiffré, l'empreinte SHA-256 du fichier analysé, la date
d'analyse, les alertes classées par sévérité, trois graphiques et trois recommandations.

## Bonus : suivi continu (équivalent de `tail -f`)

Avec `--follow`, le fichier est surveillé en continu et chaque alerte s'affiche dès
qu'elle apparaît (Ctrl+C pour arrêter). Par défaut seules les nouvelles lignes sont
analysées ; `--from-start` rejoue d'abord le contenu existant.

```bash
python main.py data/live_test.log --follow --threshold 3
python main.py data/OpenSSH_2k.log --follow --from-start --alerts-log reports/alerts.jsonl
```

Pour tester sans toucher aux vrais logs, ouvrez deux terminaux. Dans le premier, lancez
la commande `--follow` ci-dessus sur un fichier de test ; dans le second :

```bash
python simulate_attack.py data/live_test.log --count 6 --delay 1
```

`simulate_attack.py` ajoute de faux échecs d'authentification (IP réservée à la
documentation, `203.0.113.50`) avec l'heure courante.

## Bonus : comparaison règles fixes vs IsolationForest

Un détecteur statistique (IsolationForest, scikit-learn) est comparé aux règles fixes
sur le même fichier. Chaque adresse IP est résumée par quelques caractéristiques
(échecs, noms d'utilisateurs distincts, durée, pic par minute, etc.), puis le modèle
signale les profils atypiques.

```bash
python compare.py data/OpenSSH_2k.log
python compare.py data/OpenSSH_2k.log --contamination 0.1
```

| Option | Rôle | Défaut |
|---|---|---|
| `--contamination` | part d'IP supposées atypiques, dans ]0, 0.5] | 0.05 |
| `--threshold`, `--window`, `--users` | seuils des règles de référence | 5, 10, 5 |
| `--year` | année des logs | 2025 |
| `--output-dir` | dossier de sortie | `reports` |

Résultats : `reports/comparison.md` (recouvrement, effet de `contamination`, IP signalées
par une seule approche) et `reports/comparison.png` (graphique).

Il n'existe pas de vérité terrain : les règles servent de référence, pas de vérité.
L'interprétation est dans `docs/analyse_critique.md`.

## Tests et audit

```bash
pytest
bandit -r ssh_guard main.py report.py compare.py simulate_attack.py -f txt -o bandit_report.txt
bandit -r ssh_guard main.py report.py compare.py simulate_attack.py -f json -o bandit_report.json
```

Le résultat de `bandit` est conservé dans `bandit_report.txt` et `bandit_report.json`.
Les tests sont exclus de l'audit (les `assert` de pytest déclenchent l'alerte B101).
Deux alertes B105 (faux positifs sur les étiquettes de l'énumération `EventType`)
sont justifiées par `# nosec B105` dans `ssh_guard/models.py`.

Sous Windows, deux tests de `tests/test_follow.py` sont ignorés (« skipped ») : ils
renomment ou suppriment un fichier ouvert, ce que Windows interdit.

## Structure

```
ssh_guard/
├── ssh_guard/
│   ├── models.py        EventType, LogEntry
│   ├── parser.py        LogParser (générateur, regex, compteurs)
│   ├── alerts.py        Severity, Alert
│   ├── detectors.py     Detector (ABC), StreamingDetector,
│   │                    BruteForce / UserEnumeration / Compromise
│   ├── engine.py        DetectionEngine (mode lot et mode flux)
│   ├── follow.py        suivi d'un fichier en croissance (tail -f)
│   ├── live.py          traitement et affichage des alertes en temps réel
│   ├── export.py        export JSON des alertes
│   ├── ml_detector.py   profils par IP et détecteur IsolationForest
│   ├── comparison.py    comparaison règles fixes vs modèle
│   ├── analysis.py      statistiques pandas
│   ├── plots.py         graphiques matplotlib
│   └── integrity.py     SHA-256 par blocs
├── tests/               tests pytest
├── docs/analyse_critique.md
├── main.py              détection (CLI), mode lot et mode --follow
├── report.py            génération du rapport
├── compare.py           comparaison règles fixes vs IsolationForest
└── simulate_attack.py   fausses attaques pour tester --follow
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
- **Mode lot et mode flux.** Les détecteurs partagent la même logique : `detect()` est
  écrit au-dessus de `feed()`. En suivi continu, l'alerte est émise dès que le seuil
  est franchi (puis une fois de plus si l'épisode devient HIGH), car la fin d'un
  épisode peut ne jamais être observée sur un flux.
- **Suivi de fichier.** Scrutation périodique (pas de dépendance externe, même
  comportement sous Windows, Linux et macOS), gestion de la troncature et de la rotation.
  Limite : l'état par IP n'expire jamais, ce qui serait à corriger pour un usage prolongé.
- **Détecteur statistique.** Non supervisé : `contamination` fixe le nombre d'IP signalées,
  quel que soit le niveau réel de menace. Les règles restent la référence.
- **Sécurité.** Pas de `eval`, `exec` ni `subprocess`, aucun secret ni chemin en dur,
  arguments validés, noms d'utilisateurs neutralisés dans le rapport Markdown.

Voir `docs/analyse_critique.md` pour les seuils, les faux positifs et négatifs, et les limites.