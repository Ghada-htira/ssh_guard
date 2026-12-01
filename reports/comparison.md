# Comparaison : règles fixes vs IsolationForest

- Fichier analysé : `OpenSSH_2k.log`
- Règles : N=5, T=10 min, K=5
- IsolationForest : contamination = 0.05, 26 IP distinctes profilées

> Pas de vérité terrain : les règles servent de référence, pas de vérité. Voir les limites en fin de document.

## Résultat principal

| IP signalées par les règles | par le modèle | par les deux | précision | rappel | Jaccard |
|---|---|---|---|---|---|
| 9 | 2 | 2 | 1.00 | 0.22 | 0.22 |

## Influence de `contamination`

| contamination | IP modèle | en commun | précision | rappel | Jaccard |
|---|---|---|---|---|---|
| 0.02 | 1 | 1 | 1.00 | 0.11 | 0.11 |
| 0.05 | 2 | 2 | 1.00 | 0.22 | 0.22 |
| 0.1 | 3 | 3 | 1.00 | 0.33 | 0.33 |
| 0.2 | 4 | 4 | 1.00 | 0.44 | 0.44 |

## IP signalées par le modèle seulement

_Aucune._

## IP signalées par les règles seulement

| IP | failures | distinct_users | events | duration_s | peak_per_min | invalid_ratio | accepted |
|---|---|---|---|---|---|---|---|
| 103.99.0.122 | 46 | 19 | 81 | 6805 | 23 | 0.76 | 0 |
| 112.95.230.3 | 26 | 3 | 28 | 59 | 26 | 0.08 | 0 |
| 5.188.10.180 | 18 | 7 | 27 | 112 | 13 | 0.94 | 0 |
| 185.190.58.151 | 17 | 4 | 24 | 336 | 5 | 1.00 | 0 |
| 123.235.32.19 | 7 | 1 | 7 | 116 | 5 | 0.00 | 0 |
| 119.4.203.64 | 6 | 1 | 7 | 14 | 6 | 1.00 | 0 |
| 60.2.12.12 | 5 | 1 | 5 | 28 | 5 | 0.00 | 0 |

## Limites de la comparaison

- `contamination` impose le NOMBRE d'IP signalées : le modèle en signale toujours à peu près cette proportion, même sans attaque. Les règles, elles, signalent 0 ou beaucoup selon les données.
- Le modèle ne justifie pas sa décision ; une règle dit exactement quel seuil a été franchi.
- Sur un jeu de 2 000 lignes, le nombre d'IP est faible : les résultats du modèle sont peu stables (voir la graine `random_state`).
- Les deux approches voient les mêmes événements : une attaque très lente reste invisible aux deux.
