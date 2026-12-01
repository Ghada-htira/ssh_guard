# Rapport d'analyse des logs SSH

## Intégrité des preuves

- Fichier analysé : `OpenSSH_2k.log`
- SHA-256 : `1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f`
- Date de l'analyse : 2026-11-27 00:20:40
- Année supposée pour les dates (absente des logs) : 2025

## Résumé chiffré

| Indicateur | Valeur |
|---|---|
| Lignes lues | 2000 |
| Lignes reconnues | 632 |
| Lignes ignorées | 1368 |
| Échecs d'authentification | 518 |
| Connexions réussies | 1 |
| Adresses IP distinctes (échecs) | 23 |
| Part d'échecs sur utilisateurs invalides | 26.1 % |
| Alertes (CRITICAL / HIGH / MEDIUM / LOW) | 0 / 9 / 5 / 0 |

Paramètres de détection : N = 5 échecs, T = 10 min, K = 5 utilisateurs.

## Alertes par sévérité

### HIGH (9)

| Règle | IP | Événements | Début | Fin | Description |
|---|---|---|---|---|---|
| BRUTE_FORCE | 112.95.230.3 | 26 | 10/12 07:27:52 | 10/12 07:28:51 | 26 échecs d'authentification (seuil 5 en 10 min) |
| BRUTE_FORCE | 5.188.10.180 | 18 | 10/12 08:24:35 | 10/12 08:26:24 | 18 échecs d'authentification (seuil 5 en 10 min) |
| BRUTE_FORCE | 185.190.58.151 | 17 | 10/12 09:07:58 | 10/12 09:12:59 | 17 échecs d'authentification (seuil 5 en 10 min) |
| USER_ENUMERATION | 103.99.0.122 | 81 | 10/12 09:11:20 | 10/12 11:04:45 | 19 noms d'utilisateurs distincts essayés (seuil 5) |
| BRUTE_FORCE | 103.99.0.122 | 30 | 10/12 09:11:21 | 10/12 09:12:44 | 30 échecs d'authentification (seuil 5 en 10 min) |
| BRUTE_FORCE | 187.141.143.180 | 80 | 10/12 09:12:48 | 10/12 09:20:02 | 80 échecs d'authentification (seuil 5 en 10 min) |
| USER_ENUMERATION | 187.141.143.180 | 109 | 10/12 09:12:48 | 10/12 09:20:02 | 28 noms d'utilisateurs distincts essayés (seuil 5) |
| BRUTE_FORCE | 183.62.140.253 | 286 | 10/12 10:54:29 | 10/12 11:04:43 | 286 échecs d'authentification (seuil 5 en 10 min) |
| BRUTE_FORCE | 103.99.0.122 | 16 | 10/12 11:03:39 | 10/12 11:04:45 | 16 échecs d'authentification (seuil 5 en 10 min) |

### MEDIUM (5)

| Règle | IP | Événements | Début | Fin | Description |
|---|---|---|---|---|---|
| BRUTE_FORCE | 123.235.32.19 | 7 | 10/12 07:32:27 | 10/12 07:34:23 | 7 échecs d'authentification (seuil 5 en 10 min) |
| USER_ENUMERATION | 5.188.10.180 | 27 | 10/12 08:24:32 | 10/12 08:26:24 | 7 noms d'utilisateurs distincts essayés (seuil 5) |
| BRUTE_FORCE | 60.2.12.12 | 5 | 10/12 10:04:54 | 10/12 10:05:22 | 5 échecs d'authentification (seuil 5 en 10 min) |
| BRUTE_FORCE | 119.4.203.64 | 6 | 10/12 10:14:01 | 10/12 10:14:13 | 6 échecs d'authentification (seuil 5 en 10 min) |
| USER_ENUMERATION | 183.62.140.253 | 295 | 10/12 10:54:27 | 10/12 11:04:43 | 10 noms d'utilisateurs distincts essayés (seuil 5) |

## Analyse statistique

### Top 10 des adresses IP (échecs)

| Adresse IP | Échecs |
|---|---|
| 183.62.140.253 | 286 |
| 187.141.143.180 | 80 |
| 103.99.0.122 | 46 |
| 112.95.230.3 | 26 |
| 5.188.10.180 | 18 |
| 185.190.58.151 | 17 |
| 123.235.32.19 | 7 |
| 119.4.203.64 | 6 |
| 52.80.34.196 | 5 |
| 60.2.12.12 | 5 |

![Top des adresses IP](top_ips.png)

### Répartition horaire

![Répartition horaire](hourly.png)

### Noms d'utilisateurs les plus ciblés

| Nom d'utilisateur | Échecs |
|---|---|
| root | 368 |
| admin | 44 |
| support | 6 |
| oracle | 6 |
| uucp | 5 |
| test | 5 |
| user | 4 |
| inspur | 3 |
| 1234 | 3 |
| ftp | 3 |

![Noms d'utilisateurs ciblés](top_usernames.png)

## Recommandations de remédiation

1. **Blocage automatique des adresses répétées (fail2ban ou équivalent).**
   9 adresses IP distinctes ont déclenché au moins une alerte, et la plus active
   totalise 286 échecs d'authentification. Bannir une IP après N échecs
   (même seuil que la détection) coupe ces attaques automatisées à faible coût.
   Limite : une passerelle NAT partagée peut être bannie à tort (voir note critique).

2. **Authentification par clé uniquement (`PasswordAuthentication no`).**
   Toutes les attaques observées visent des mots de passe. Désactiver cette méthode
   les rend inopérantes, quel que soit le nombre d'essais, et supprime le risque
   de compromission par mot de passe faible.

3. **Désactiver la connexion root (`PermitRootLogin no`) et restreindre les comptes
   autorisés (`AllowUsers`).** Le compte « root » représente 71.0 % des
   échecs et 26.1 % des échecs visent des utilisateurs inexistants : les
   attaquants testent des listes de comptes courants. Ne laisser connectables que
   les comptes nécessaires réduit fortement la surface d'attaque.
