# ssh_guard

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)

**ssh_guard** est un outil Python **défensif** d'analyse de journaux d'authentification
`sshd`. Il repère les tentatives d'intrusion par force brute, signale les comptes
potentiellement compromis, et produit un rapport exploitable par une équipe de sécurité.
Il fonctionne sur un fichier complet ou en **suivi continu** (équivalent de `tail -f`),
et n'effectue **aucune connexion réseau** : tout est analysé localement.

Le projet a été développé et validé sur le jeu de données public
[Loghub SSH](https://github.com/logpai/loghub), des journaux réels et anonymisés d'un
serveur SSH exposé sur Internet.

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Installation](#installation)
- [Démarrage rapide](#démarrage-rapide)
- [Règles de détection](#règles-de-détection)
- [Référence de la ligne de commande](#référence-de-la-ligne-de-commande)
- [Suivi continu](#suivi-continu)
- [Rapport d'analyse](#rapport-danalyse)
- [Comparaison avec un détecteur statistique](#comparaison-avec-un-détecteur-statistique)
- [Géolocalisation des adresses IP](#géolocalisation-des-adresses-ip)
- [Architecture](#architecture)
- [Choix de conception](#choix-de-conception)
- [Sécurité de l'outil](#sécurité-de-loutil)
- [Tests et audit](#tests-et-audit)
- [Limites et pistes d'amélioration](#limites-et-pistes-damélioration)
- [Données, vie privée et licences](#données-vie-privée-et-licences)

## Fonctionnalités

- **Analyse robuste** : lecture ligne par ligne par un générateur (le fichier n'est jamais
  chargé en mémoire), extraction par expressions régulières, compteurs de lignes lues,
  reconnues et ignorées. Les lignes mal formées ou non pertinentes n'interrompent jamais
  l'analyse.
- **Trois règles de détection** extensibles : force brute, énumération de comptes,
  compromission possible. Seuils configurables en ligne de commande.
- **Fenêtre glissante efficace** : une `deque` par adresse IP, coût linéaire en nombre
  d'événements.
- **Mode lot et mode flux** : la même logique de détection sert à l'analyse d'un fichier
  complet et au suivi d'un fichier en croissance, avec alertes en temps réel.
- **Rapport automatique** en Markdown : résumé chiffré, empreinte SHA-256 du fichier
  analysé, alertes par sévérité, graphiques, recommandations de remédiation.
- **Exports** : alertes au format JSON, ou ajoutées au fil de l'eau à un fichier JSON Lines.
- **Détecteur statistique optionnel** (IsolationForest) comparé aux règles fixes.
- **Géolocalisation hors ligne** des adresses IP avec une base MaxMind GeoLite2.
- **Une centaine de tests automatisés** (pytest) et un audit de sécurité statique (bandit).

## Installation

Python 3.10 ou plus récent est requis.

```bash
git clone https://github.com/Ghada-htira/ssh_guard.git
cd ssh_guard
python -m venv .venv
```

Activation de l'environnement virtuel :

```powershell
# Windows (PowerShell)
.venv\Scripts\Activate.ps1
```

```bash
# macOS / Linux
source .venv/bin/activate
```

Puis :

```bash
pip install -r requirements.txt
```

**Données.** Aucun journal n'est fourni avec le dépôt. Téléchargez par exemple
`OpenSSH_2k.log` (environ 2 000 lignes) depuis le dossier `SSH` du dépôt
[Loghub](https://github.com/logpai/loghub) et placez-le dans `data/`. Tout fichier au
format syslog d'`sshd` convient.

## Démarrage rapide

```bash
python main.py data/OpenSSH_2k.log
```

Sortie (extrait, sur le jeu `OpenSSH_2k.log`) :

```text
Lignes lues : 2001 | reconnues : 633 | ignorées : 1368
14 alerte(s)

[HIGH    ] BRUTE_FORCE         112.95.230.3    10/12 07:27:52 -> 07:28:51  n=26  26 échecs d'authentification (seuil 5 en 10 min)
[HIGH    ] USER_ENUMERATION    103.99.0.122    10/12 09:11:20 -> 11:04:45  n=81  19 noms d'utilisateurs distincts essayés (seuil 5)
[HIGH    ] BRUTE_FORCE         183.62.140.253  10/12 10:54:29 -> 11:04:43  n=286  286 échecs d'authentification (seuil 5 en 10 min)
```

Chaque ligne indique la sévérité, la règle, l'adresse IP, la période concernée, le nombre
d'événements et une description. Les alertes sont triées par sévérité décroissante, puis
par date.

Quelques variantes :

```bash
# Seuils plus sensibles : 3 échecs en 5 minutes, 4 noms d'utilisateurs distincts
python main.py data/OpenSSH_2k.log --threshold 3 --window 5 --users 4

# Export des alertes au format JSON
python main.py data/OpenSSH_2k.log --json reports/alerts.json

# Génération du rapport complet (Markdown + graphiques) dans reports/
python report.py data/OpenSSH_2k.log
```

## Règles de détection

Les trois règles partagent les paramètres **N** (`--threshold`), **T** (`--window`, en
minutes) et **K** (`--users`).

| Règle | Se déclenche quand… | Sévérité |
|---|---|---|
| `BRUTE_FORCE` | une même IP cumule au moins **N** échecs d'authentification dans une fenêtre glissante de **T** minutes | `MEDIUM`, puis `HIGH` à partir de 3 × N échecs |
| `USER_ENUMERATION` | une même IP essaie au moins **K** noms d'utilisateurs distincts | `MEDIUM`, puis `HIGH` à partir de 3 × K noms |
| `POSSIBLE_COMPROMISE` | une connexion réussie provient d'une IP qui venait d'enchaîner au moins **N** échecs dans les **T** minutes précédentes | `CRITICAL` |

Précisions de comportement :

- **Fenêtre inclusive.** Deux échecs espacés d'exactement T minutes comptent dans la même
  fenêtre.
- **Une alerte par épisode.** Tant qu'une IP reste au-dessus du seuil, l'alerte est
  étendue (fin et nombre d'événements mis à jour) au lieu d'être répétée. Une nouvelle
  alerte n'apparaît qu'après une pause qui fait redescendre l'IP sous le seuil.
- **Énumération sans fenêtre.** Elle compte les noms distincts sur toute la période
  analysée. Les lignes `Invalid user` y sont incluses : un ensemble de noms ne double pas
  le comptage.
- **Compromission.** Après l'alerte, les échecs de l'IP sont effacés pour ne pas alerter
  une seconde fois sur les mêmes événements.

### Événements reconnus

| Type | Motif dans le journal | Compté comme échec |
|---|---|---|
| `FAILED_PASSWORD` | `Failed password for <user> from <ip>` | oui |
| `FAILED_PASSWORD_INVALID_USER` | `Failed password for invalid user <user> from <ip>` | oui |
| `ACCEPTED` | `Accepted <méthode> for <user> from <ip>` | non |
| `INVALID_USER` | `Invalid user <user> from <ip>` | non |
| `MAX_AUTH_EXCEEDED` | `maximum authentication attempts exceeded for ...` | non |

`INVALID_USER` n'est volontairement pas compté comme un échec : cette ligne accompagne
souvent un `Failed password for invalid user` et doublerait le comptage.

### Lignes ignorées

Sur le jeu `OpenSSH_2k.log`, 1 368 lignes sur 2 001 ne sont pas retenues. Ce sont pour
l'essentiel des échos ou des événements sans valeur propre pour la détection :

| Motif | Raison de l'exclusion |
|---|---|
| `pam_unix(sshd:auth): authentication failure`, `check pass; user unknown` | écho PAM de chaque échec : les compter doublerait les échecs |
| `input_userauth_request: invalid user ...` | doublon de lignes déjà analysées |
| `Received disconnect`, `Connection closed`, `Did not receive identification string` | événements de connexion, pas de résultat d'authentification |
| `PAM N more authentication failures`, `ignoring max retries` | lignes de synthèse : doublon des échecs déjà comptés |
| `reverse mapping checking getaddrinfo ... POSSIBLE BREAK-IN ATTEMPT` | avertissement DNS sans nom d'utilisateur |

Les lignes `message repeated N times` sont aussi ignorées, ce qui sous-estime légèrement
le nombre d'échecs.

## Référence de la ligne de commande

### `main.py` : détection

```text
python main.py LOGFILE [options]
```

| Option | Rôle | Défaut |
|---|---|---|
| `--threshold N` | nombre d'échecs déclenchant une alerte de force brute (et de compromission) | 5 |
| `--window T` | taille de la fenêtre glissante, en minutes | 10 |
| `--users K` | nombre de noms d'utilisateurs distincts déclenchant l'alerte d'énumération | 5 |
| `--year` | année des journaux (absente du format syslog) | 2025 |
| `--json FICHIER` | exporte les alertes au format JSON (mode lot) | désactivé |
| `--geo BASE.mmdb` | ajoute le pays de chaque IP aux alertes (voir [Géolocalisation](#géolocalisation-des-adresses-ip)) | désactivé |
| `--follow` | suit le fichier en continu, alertes en temps réel | désactivé |
| `--from-start` | avec `--follow` : rejoue d'abord le contenu existant | désactivé |
| `--poll-interval S` | avec `--follow` : intervalle de scrutation, en secondes | 1.0 |
| `--alerts-log FICHIER` | avec `--follow` : ajoute chaque alerte à un fichier JSON Lines | désactivé |

Toutes les entrées sont validées : les nombres doivent être des entiers strictement
positifs, le fichier de logs doit exister, les fichiers de sortie doivent pointer vers un
dossier existant. Les combinaisons incohérentes sont refusées avec un message clair
(`--json` avec `--follow`, `--from-start` ou `--alerts-log` sans `--follow`,
`--alerts-log` identique au fichier analysé).

### Autres scripts

| Script | Rôle |
|---|---|
| `report.py LOGFILE` | génère le rapport Markdown et les graphiques dans `reports/` |
| `compare.py LOGFILE` | compare les règles fixes à un détecteur IsolationForest |
| `geo_report.py LOGFILE --geo BASE.mmdb` | répartition géographique des échecs d'authentification |
| `simulate_attack.py FICHIER` | ajoute de fausses attaques à un fichier de test pour essayer `--follow` |

## Suivi continu

Avec `--follow`, le fichier est surveillé en continu et chaque alerte s'affiche dès
qu'elle apparaît (Ctrl+C pour arrêter, un résumé s'affiche alors).

```bash
# Nouvelles lignes seulement, alertes ajoutées à un fichier JSON Lines
python main.py /var/log/auth.log --follow --alerts-log reports/alerts.jsonl

# Rejouer d'abord l'historique, puis continuer à suivre le fichier
python main.py data/OpenSSH_2k.log --follow --from-start
```

Fonctionnement :

- Par défaut, le suivi démarre **à la fin du fichier** : seules les lignes futures sont
  analysées. `--from-start` rejoue d'abord tout le contenu existant.
- Le fichier est interrogé à intervalle régulier (`--poll-interval`). Cette approche n'a
  aucune dépendance externe et se comporte de la même façon sous Windows, Linux et macOS.
- Une ligne écrite à moitié n'est analysée qu'une fois son retour à la ligne arrivé.
- La **troncature** (`copytruncate`) et la **rotation** du fichier (remplacement par un
  nouveau fichier) sont détectées.
- Les détecteurs passent en mode « temps réel » : l'alerte est émise **dès que le seuil
  est franchi**, sans attendre la fin de l'épisode (qui, sur un flux, peut ne jamais être
  observée). Une seconde alerte est émise si l'épisode atteint la sévérité `HIGH`, soit au
  plus deux alertes par épisode.

### Essayer sans toucher aux vrais journaux

Dans un premier terminal :

```bash
python main.py data/live_test.log --follow --threshold 3
```

Dans un second :

```bash
python simulate_attack.py data/live_test.log --count 6 --delay 1
```

`simulate_attack.py` ajoute de faux échecs avec l'heure courante. L'adresse simulée par
défaut (`203.0.113.50`) appartient à la plage réservée à la documentation : elle
n'appartient à personne.

## Rapport d'analyse

```bash
python report.py data/OpenSSH_2k.log
```

Le rapport est écrit dans `reports/report.md`, avec ses graphiques au format PNG. Il contient :

- un **résumé chiffré** : lignes lues, reconnues et ignorées, adresses IP distinctes,
  part d'échecs sur des utilisateurs invalides, compte le plus ciblé ;
- l'**empreinte SHA-256** du fichier analysé et la **date d'analyse**, pour établir
  l'intégrité de la preuve (le hachage est calculé par blocs de 1 Mio, donc en mémoire
  constante, même sur un très gros fichier) ;
- les **alertes classées par sévérité** ;
- le **top 10 des adresses IP** les plus actives, la **répartition horaire** des
  tentatives et les **noms d'utilisateurs les plus ciblés** (analyse pandas) ;
- trois graphiques lisibles (titres, axes étiquetés, unités) ;
- **trois recommandations de remédiation** argumentées. Les chiffres qui les appuient (par
  exemple la part de `root` dans les échecs) sont calculés à partir des données, pas écrits
  en dur.

Les noms d'utilisateurs proviennent des journaux, donc d'un attaquant potentiel : ils sont
neutralisés avant d'être écrits dans le rapport Markdown.

## Comparaison avec un détecteur statistique

Les règles fixes dépendent de seuils choisis à la main. `compare.py` les confronte à un
détecteur **non supervisé** (IsolationForest, scikit-learn) qui apprend à quoi ressemble
un comportement courant dans le jeu de données et signale les adresses IP atypiques.

```bash
python compare.py data/OpenSSH_2k.log
python compare.py data/OpenSSH_2k.log --contamination 0.1
```

Chaque adresse IP est résumée par sept caractéristiques : nombre d'échecs, noms
d'utilisateurs distincts, nombre d'événements, durée d'activité, pic d'échecs par minute,
part d'échecs sur utilisateurs invalides, présence d'une connexion réussie.

| Option | Rôle | Défaut |
|---|---|---|
| `--contamination` | part d'IP supposées atypiques, dans ]0, 0.5] | 0.05 |
| `--threshold`, `--window`, `--users` | seuils des règles servant de référence | 5, 10, 5 |
| `--year` | année des journaux | 2025 |
| `--output-dir` | dossier de sortie | `reports` |

Le détecteur est reproductible (graine fixe), ne retourne rien en dessous de 20 adresses IP
(trop peu de données) et ne signale jamais une IP sans échec.

La comparaison produit `reports/comparison.md` (recouvrement, effet de `contamination`, IP
signalées par une seule approche) et `reports/comparison.png` :

![Règles fixes et IsolationForest](reports/comparison.png)

**Il n'existe pas de vérité terrain** : les règles servent de référence, pas de vérité.
Sur `OpenSSH_2k.log` (26 adresses IP profilées), les règles signalent 9 IP et le modèle 2,
toutes déjà signalées par les règles (précision 1,00, rappel 0,22). Le modèle ne trouve
rien de nouveau : il suppose que les anomalies sont rares, alors qu'ici plus du tiers des IP
sont signalées par les règles. Les règles restent l'outil de détection principal ; le modèle
est surtout utile pour classer les cas les plus extrêmes. L'analyse détaillée est dans
[`docs/analyse_critique.md`](docs/analyse_critique.md).

## Géolocalisation des adresses IP

Les pays sont déterminés **hors ligne** avec une base MaxMind GeoLite2 : aucune requête
réseau, la base est lue sur le disque.

**Mise en place.** La base n'est pas incluse dans le dépôt. Créez un compte gratuit sur
[maxmind.com](https://www.maxmind.com), acceptez le contrat de licence GeoLite, téléchargez
**GeoLite2 Country** au format **MMDB** et placez le fichier dans `data/geo/` (les fichiers
`.mmdb` sont ignorés par git). La base **City** fonctionne aussi.

```bash
pip install geoip2
python main.py data/OpenSSH_2k.log --geo data/geo/GeoLite2-Country.mmdb
python geo_report.py data/OpenSSH_2k.log --geo data/geo/GeoLite2-Country.mmdb
```

Avec `--geo`, chaque alerte reçoit un suffixe : le code pays (`[CN]`), `[privée]` pour une
adresse non routable (jamais cherchée dans la base), ou `[?]` pour une adresse publique
absente de la base. L'option fonctionne aussi avec `--follow`.

```text
[HIGH    ] BRUTE_FORCE         183.62.140.253  10/12 10:54:29 -> 11:04:43  n=286  286 échecs d'authentification (seuil 5 en 10 min)  [CN]
```

`geo_report.py` écrit `reports/geo_report.md` (échecs et IP distinctes par pays, top des
adresses IP) et `reports/geo_countries.png`. Sur `OpenSSH_2k.log`, 519 échecs
d'authentification proviennent de 10 pays ; la Chine en représente 66 %.

![Origine des échecs d'authentification](reports/geo_countries.png)

À garder en tête : la localisation d'une IP est approximative et indique où l'adresse est
enregistrée, pas où se trouve l'attaquant. Les VPN, les proxys et les machines compromises
faussent le pays, et un pays très présent n'est pas une raison de le bloquer en entier.
Un pays peut aussi cacher une seule adresse très active : sur l'exemple ci-dessus, le Mexique
(15 % des échecs) correspond à une seule IP.

## Architecture

```text
                       ┌──────────────┐
 fichier de logs ───▶  │  LogParser   │  générateur : lit ligne par ligne,
 (lot ou suivi)        │  (regex)     │  compteurs lues / reconnues / ignorées
                       └──────┬───────┘
                              │  LogEntry (immuable) + EventType
                              ▼
                       ┌──────────────┐
                       │ Detection    │  exécute les détecteurs, agrège
                       │ Engine       │  et trie par sévérité puis par date
                       └──────┬───────┘
        ┌─────────────────────┼─────────────────────┐
        ▼                     ▼                     ▼
 BruteForceDetector  UserEnumerationDetector  CompromiseDetector     (Detector, ABC)
        └─────────────────────┬─────────────────────┘
                              ▼
                           Alert ──▶ affichage · JSON · JSON Lines · rapport · pays
```

```text
ssh_guard/
├── ssh_guard/
│   ├── models.py        EventType, LogEntry
│   ├── parser.py        LogParser : générateur, regex, compteurs
│   ├── alerts.py        Severity, Alert
│   ├── detectors.py     Detector (ABC), StreamingDetector,
│   │                    BruteForce / UserEnumeration / Compromise
│   ├── engine.py        DetectionEngine (mode lot et mode flux)
│   ├── follow.py        suivi d'un fichier en croissance
│   ├── live.py          traitement et affichage des alertes en temps réel
│   ├── export.py        export JSON des alertes
│   ├── analysis.py      statistiques pandas
│   ├── plots.py         graphiques matplotlib
│   ├── integrity.py     empreinte SHA-256 par blocs
│   ├── ml_detector.py   profils par IP et détecteur IsolationForest
│   ├── comparison.py    comparaison règles fixes / modèle
│   └── geo.py           géolocalisation GeoLite2 hors ligne
├── tests/               tests pytest
├── docs/
│   └── analyse_critique.md
├── reports/             rapports et graphiques générés
├── data/                journaux à analyser (non versionnés)
├── main.py              détection (lot et suivi continu)
├── report.py            rapport d'analyse
├── compare.py           règles fixes vs IsolationForest
├── geo_report.py        rapport géographique
├── simulate_attack.py   fausses attaques pour tester le suivi continu
├── bandit_report.txt    résultat de l'audit de sécurité
├── bandit_report.json
├── pytest.ini
└── requirements.txt
```

## Choix de conception

- **Année manquante.** Le format syslog n'indique pas l'année : 2025 est utilisée par
  défaut (`--year` pour la changer). Seuls les écarts de temps comptent pour la
  détection. Limite : des journaux à cheval sur deux années (décembre puis janvier)
  seraient mal ordonnés.
- **Mémoire.** La lecture est paresseuse. En mode lot, `DetectionEngine` matérialise et
  trie seulement les événements reconnus (bien moins nombreux que les lignes brutes), car
  plusieurs détecteurs doivent les parcourir. En mode flux, rien n'est matérialisé.
- **Complexité.** Chaque événement entre dans une `deque` puis en sort au plus une fois :
  le coût de la fenêtre glissante est en O(n), pas quadratique.
- **Un seul code pour deux modes.** `detect()` est écrit au-dessus de `feed()` : le mode
  lot et le mode flux partagent exactement la même logique, vérifiée par des tests
  comparant les deux sur des données aléatoires.
- **Extensibilité.** Un nouveau détecteur hérite de `Detector` (ou de `StreamingDetector`
  pour le suivi continu) et s'ajoute à la liste donnée à `DetectionEngine`.
- **Sévérités.** Le passage de `MEDIUM` à `HIGH` à 3 × le seuil est un choix arbitraire,
  documenté et facile à modifier.
- **Alertes valables dans l'ordre chronologique.** Le suivi continu suppose que les lignes
  arrivent dans l'ordre, ce qui est le cas d'un journal que l'on suit en direct.

## Sécurité de l'outil

L'outil analyse des données produites par des attaquants potentiels ; il est donc écrit
pour ne pas leur faire confiance.

- Aucun `eval`, `exec` ni `subprocess`, aucun secret ni chemin en dur.
- Arguments de la ligne de commande validés (types, bornes, existence des fichiers,
  combinaisons d'options).
- Adresses IP validées avec le module `ipaddress` ; une ligne dont l'IP ou la date est
  invalide est comptée comme ignorée.
- Noms d'utilisateurs neutralisés avant d'être écrits dans le rapport Markdown (un
  attaquant choisit librement le nom qu'il essaie : HTML, barres verticales, etc.).
- Lecture avec un encodage tolérant : des octets invalides ne font pas échouer l'analyse.
- Empreinte SHA-256 du fichier analysé incluse dans le rapport.

## Tests et audit

```bash
pytest
```

Une centaine de tests couvrent l'analyse (un test par type d'événement, lignes mal formées,
compteurs), chaque détecteur (cas positif, négatif et cas limite autour du seuil), le moteur,
les modes lot et flux, le suivi de fichier (sans attente réelle : l'attente est simulée et
déclenche elle-même les écritures), l'export, l'analyse pandas, le détecteur statistique et
la géolocalisation (avec un faux lecteur : la base MaxMind n'est pas nécessaire aux tests).

Sous Windows, deux tests du suivi de fichier sont ignorés : ils renomment ou suppriment un
fichier ouvert, ce que Windows interdit.

Audit de sécurité statique avec [bandit](https://bandit.readthedocs.io) :

```bash
bandit -r ssh_guard main.py report.py compare.py simulate_attack.py geo_report.py \
       -f txt -o bandit_report.txt
```

Le résultat est conservé dans `bandit_report.txt` et `bandit_report.json`. Les tests sont
exclus de l'audit : leurs `assert` déclenchent l'alerte B101, un faux positif propre à
pytest. Deux alertes B105 (« mot de passe en dur ») portaient sur les étiquettes de
l'énumération `EventType`, qui contiennent le mot « password » sans être des secrets ; elles
sont justifiées par un commentaire `# nosec B105` dans `ssh_guard/models.py`.

## Limites et pistes d'amélioration

Limites connues :

- **Attaques lentes.** Une IP qui espace ses tentatives de plus de T minutes passe sous les
  règles et sous le modèle statistique.
- **Passerelles NAT.** Plusieurs utilisateurs légitimes derrière une même adresse peuvent
  déclencher des faux positifs.
- **Attaques distribuées.** Les règles raisonnent par adresse IP : un botnet qui répartit
  ses essais sur de nombreuses adresses n'atteint le seuil sur aucune.
- **Lignes `message repeated N times`** ignorées : léger sous-comptage des échecs.
- **Suivi continu.** L'état par adresse IP n'expire jamais : il faudrait purger les IP
  inactives pour un usage de très longue durée. Les lignes doivent arriver dans l'ordre
  chronologique.
- **Détecteur statistique.** Il impose le nombre d'IP signalées via `contamination`, ne
  justifie pas ses décisions, et manque de stabilité sur peu d'adresses IP.
- **Géolocalisation.** Approximative, sensible aux VPN et proxys, et la base actuelle peut
  différer de la réalité au moment des faits pour de vieux journaux.

Pistes d'amélioration : seuils adaptatifs ou par sous-réseau, alertes par e-mail ou
webhook, blocage automatique (via un pare-feu) à partir des alertes `HIGH`, purge des états
inactifs, détection d'attaques distribuées par regroupement de sous-réseaux, support
d'autres formats de journaux.

L'analyse critique complète (choix des seuils, faux positifs et négatifs, limites) est dans
[`docs/analyse_critique.md`](docs/analyse_critique.md).

## Données, vie privée et licences

- **Usage défensif.** L'outil analyse des données existantes ; il n'émet aucune requête
  réseau et ne contient aucun code offensif.
- **Journaux.** Les adresses IP et les noms d'utilisateurs présents dans des journaux réels
  peuvent constituer des données personnelles : ne publiez pas vos propres journaux. Les
  fichiers `.log` du dossier `data/` sont exclus du dépôt.
- **Loghub.** Les journaux de démonstration proviennent du dépôt public
  [Loghub](https://github.com/logpai/loghub) ; consultez-le pour ses conditions
  d'utilisation.
- **GeoLite2.** La base MaxMind n'est pas redistribuée avec ce dépôt. Elle est soumise au
  contrat de licence GeoLite de MaxMind, que vous acceptez en créant votre compte. Ce
  produit inclut des données GeoLite2 créées par MaxMind, disponibles sur
  <https://www.maxmind.com>.
- **Licence du code.** À préciser par l'auteur du dépôt (par exemple MIT) en ajoutant un
  fichier `LICENSE`.