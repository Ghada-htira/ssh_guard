# Origine géographique des échecs d'authentification

- Fichier analysé : `OpenSSH_2k.log`
- Échecs d'authentification : 519
- Pays distincts (hors adresses privées ou inconnues) : 10

## Top 10 pays

| Pays | Nom | IP distinctes | Échecs | Part |
|---|---|---|---|---|
| CN | China | 10 | 341 | 66% |
| MX | Mexico | 1 | 80 | 15% |
| VN | Vietnam | 4 | 53 | 10% |
| RU | Russia | 2 | 19 | 4% |
| SG | Singapore | 1 | 17 | 3% |
| US | United States | 2 | 4 | 1% |
| FR | France | 1 | 2 | 0% |
| OM | Oman | 1 | 1 | 0% |
| BR | Brazil | 1 | 1 | 0% |
| DE | Germany | 1 | 1 | 0% |

## Top 10 adresses IP

| IP | Échecs | Pays |
|---|---|---|
| 183.62.140.253 | 286 | CN |
| 187.141.143.180 | 80 | MX |
| 103.99.0.122 | 46 | VN |
| 112.95.230.3 | 26 | CN |
| 5.188.10.180 | 18 | RU |
| 185.190.58.151 | 17 | SG |
| 123.235.32.19 | 7 | CN |
| 119.4.203.64 | 6 | CN |
| 52.80.34.196 | 5 | CN |
| 60.2.12.12 | 5 | CN |

## Limites

- La géolocalisation d'une IP est approximative (surtout au niveau de la ville) : elle indique où l'adresse est enregistrée, pas où se trouve l'attaquant.
- VPN, proxys et machines compromises faussent le pays : un pays très présent n'est pas forcément la source réelle de l'attaque.
- Un pays très représenté n'est pas une raison de bloquer tout le pays : des utilisateurs légitimes peuvent s'y trouver.

Ce produit inclut des données GeoLite2 créées par MaxMind, disponibles sur https://www.maxmind.com.
