# Attaque 1 — Force brute (FTP / SSH)

**L'attaque.** Essayer des mots de passe en rafale sur un service (`ftp-patator` / `ssh-patator`, hydra). Chaque
tentative ratée est un **flux pauvre** : une connexion courte qui n'échange presque pas d'octets. On étudie ici
**deux façons de l'évader**, et les **features du modèle** disent laquelle a une chance.

## Ce que le modèle regarde

![Features du modèle force brute](features_force_brute.svg)

La décision repose sur des **tailles de paquets** (`Bwd Packet Length Max/Std/Mean`, `Average Packet Size`,
`Packet Length Max/Mean/Variance`, `Total Length of Bwd Packet`) : un login raté est **pauvre** en octets, une
vraie session FTP est **riche**. C'est cet écart de taille que le modèle exploite.

> ⚠️ `Flow IAT Min` arrive en tête, mais c'est un temps **intra-flux** (écart minimal entre deux paquets d'un
> même flux) : pour un flux pauvre il est quasi fixe et caractérise sa forme — ce n'est **pas** l'espacement
> *entre* flux. `SYN Flag Count` est en bas : il sépare surtout les scans, pas la force brute.

**La question d'évasion devient claire : pour tromper ce modèle, il faut changer les tailles — pas le rythme.**

## Évasion 1 — par temporisation (le temps) : ❌ échoue

![Frise : détecteur du papier vs le nôtre](frise_temporisation.svg)

La temporisation (papiers TANTRA / TrafficManipulator) ralentit et étale l'attaque. Elle a été conçue contre un
détecteur **fenêtré par hôte** (KitNET), dont les features sont des **statistiques glissantes sensibles au
rythme** :

1. **Détecteur du papier** — la rafale fait monter la stat de la fenêtre glissante → alerte.
2. **Évasion du papier (TANTRA)** — on ré-étale au rythme bénin → la stat reste basse → évadé.
3. **Notre détecteur (par-flux)** — il juge **chaque flux**. Un login raté reste un flux pauvre ; rapide OU
   espacé, **sa forme ne change pas** → détecté.

**Résultat (expérience 1) : rappel 100 % → 100 %.**
On a visé le **temps** alors que le modèle regarde les **tailles** : **énergie dépensée au mauvais endroit**.

## Évasion 2 — par camouflage (la taille) : ✅ réussit

Cette fois on vise les bonnes features. On **étoffe** chaque tentative avec de vraies commandes FTP (grosses
lignes d'arguments, réponses longues) : le login raté échange alors **autant d'octets** qu'une session bénigne.
Même cœur d'attaque, deux formes de flux opposées — vu paquet par paquet :

![Diff pcap : flux classique vs furtif](pcap_diff_flux/diff_side_by_side.svg)

| Grandeur (par flux) | 🔴 Classique | 🟢 Furtif | Rapport |
| ------------------- | -----------: | --------: | ------: |
| Octets applicatifs  |      134 o   |  4 328 o  | **×32** |
| Trames TCP          |       17     |     70    |  ×4,1   |
| Taille moyenne      |     74,8 o   |  128,1 o  |  ×1,7   |

Les features de **taille** montent dans la zone bénigne → le flux n'est plus distingué d'une session normale.
**Résultat (expérience 2) : `ftp-patator` détectée (87–100 %) → `ftp-patator-stealth` évadée (0–9 %)**, quasi
sans faux positif. Détail des paquets : [`pcap_diff_flux`](pcap_diff_flux/).

## Étude de sensibilité : taille des paquets (seuil d'évasion)

![Sensibilité de la détection à la taille des paquets](sensibilite_taille.svg)

Sur un Random Forest dédié entraîné uniquement sur `BENIGN + ftp-patator` (`20261122-125324`, 346 bénins + 51 `ftp-patator`, 100 arbres, bloc tailles/octets = **63,4 %** d'importance sur 20 features), on fait varier un facteur $k$ sur les 26 flux `ftp-patator` classiques du jeu de test (`20261123-114859`) :

| `Packet Length Mean` (facteur $k$) | `P(ATTACK)` 1 feature | `P(ATTACK)` bloc tailles | Détection (bloc tailles) |
| ---------------------------------- | --------------------- | ------------------------ | ------------------------ |
| 8,4 o (`k = 1,00`, classique) | 85,3 % | 85,3 % | **100 %** |
| **~10,2 o (`k ≈ 1,22`, seuil)** | 83,8 % | **50,0 %** | ~65 % |
| 10,9 o (`k = 1,30`) | 82,0 % | 42,1 % | 3,8 % |
| **11,7 o (`k = 1,40`)** | 81,2 % | 34,4 % | **0 %** |
| 16,7 o (`k = 2,00`) | 77,5 % | 16,8 % | **0 %** |
| 38,5 o (`ftp-patator-stealth` réel) | — | **8,6 %** | **0 %** |

**Lecture.**
* **Redondance 1D :** modifier `Packet Length Mean` seul laisse `P(ATTACK) ≥ 77,5 %` (détection **100 %**).
* **Bloc tailles (20 features) :** bascule nette autour de **`~10,2 o`** (`×1,22`) et chute monotone jusqu'à **`0 %`** de détection dès **`11,7 o`** (`×1,40`).
* **Validation lab :** le profil réel `ftp-patator-stealth` (`38,5 o`, juste sous la médiane bénigne à `42,1 o`) donne `P(ATTACK) = 8,6 %` et **0 %** de détection (0 % de faux positif sur `BENIGN`, `P = 0,9 %`).

**Méthode de variation des blocs (72 features au total).**
* **1 feature seule :** seule `Packet Length Mean` est multipliée par $k$ ; les 71 autres features restent figées.
* **Bloc tailles (20 features) :** mise à l'échelle homogène par un même facteur $k$ (comme si chaque paquet du flux devenait $k$ fois plus gros, à nombre de paquets et timings constants) :
  * **19 features linéaires ($\times k$) :** volumes totaux (`Total Length of Fwd/Bwd Packet`, `Subflow Fwd/Bwd Bytes`), statistiques de taille (`Fwd/Bwd/Packet Length Min/Max/Mean/Std`, `Average Packet Size`, `Fwd/Bwd Segment Size Avg`) et débit en octets à durée fixe (`Flow Bytes/s`).
  * **1 feature quadratique ($\times k^2$) :** `Packet Length Variance`, car $\text{Var}(kX) = k^2\,\text{Var}(X)$.
* **Features figées (52) :** nombre de paquets, IAT, durée, `Packets/s`, drapeaux TCP, tailles d'en-têtes.
* **Pertinence de l'approximation :** même si un grossissement uniforme par $k$ est plus simple que le camouflage réel (qui ajoute aussi des commandes `NOOP`/`HELP`/`FEAT`), ce choix reste cohérent : la courbe rouge du taux de détection (`%` de flux au-dessus de 50 %) croise les 50 % exactement au même seuil (`~10,2 o`) que la probabilité moyenne `P(ATTACK)` du bloc (violette) — preuve que les 26 flux basculent ensemble de façon homogène, et non par un simple effet de moyenne — et le point réel `ftp-patator-stealth` (`38,5 o → P = 8,6 %`, `0 %`) retombe directement sur la courbe (`~7 %`).

Balayage reproductible : [`code/recherche/sweep_taille_ftp.py`](../../code/recherche/sweep_taille_ftp.py) (`resultats_taille_ftp.csv`, `evolution_taille_ftp.png` / `.pdf`).

### Validation sur vrais flux générés (lab)

![Sensibilité réelle à la taille des paquets](sensibilite_taille_reel.svg)

Pour vérifier le balayage synthétique par facteur $k$, un dataset de vrais flux réseau a été généré sur le lab Docker `1-petit-lan` (`20261222-115959`, `ftp-size-real-sweep-dense`, **1 791 flux** : `831 BENIGN` + **24 paliers × 40 tentatives FTP ratées = 960 flux d'attaque**, déphasés uniformément sur `[0 ; 4,8 s]`, 0 erreur) et évalué sur le **même modèle dédié** `BENIGN + ftp-patator` (`20261122-125324`, **0,0 % de faux positifs** sur les 831 flux bénins).

> **Pourquoi filtrer les tentatives d'attaque complètes (`Flow Duration > 0,5 s`) ?**
> Sur `vsftpd`, le délai anti-force-brute avant `530 Login incorrect.` dure ~`3,3 s`. Avec le découpage CICFlowMeter en fenêtres fixes de **5 s**, environ 62 % des tentatives déphasées (`25/40`) chevauchent une frontière de fenêtre : le demi-flux tronqué (`Flow Duration ≈ 42 ms`, `Fwd = 5`, `Bwd = 5`, `Down/Up Ratio = 1`) n'a pas encore reçu la réponse `530` et fait baisser artificiellement la détection du FTP classique à `42,5 %`. En ne conservant que les **tentatives complètes (`Flow Duration > 0,5 s`, `n = 13–15` par palier)** — tout en gardant **100 % des 831 flux `BENIGN`** — on retrouve exactement le comportement attendu du modèle :

* **5 paliers `PASS` longs (sans `NOOP`, `7/7` paquets)** : comblent la zone `7,1–10,4 o` en allongeant le mot de passe testé (`pw_len` de `3` à `48`).
* **19 paliers `NOOP` (`8–10` paquets)** : allongent progressivement une ou plusieurs commandes `NOOP` (`0` à `3 × 1 350 o`) pour couvrir `9,3–214,5 o`.

| Palier / grandeur | `Packet Length Mean` | `P(ATTACK)` | Détection réelle |
| ----------------- | -------------------: | ----------: | ---------------: |
| Seuil théorique 50 % (facteur $k$) | `10,2 o` | 50,0 % | `10,3 o` (seuil) |
| **Seuil réel 50 % (`NOOP`)** | **`10,6 o`** | 50,0 % | **`10,7 o`** (seuil) |
| Seuil réel 50 % (`PASS` longs) | `9,1 o` | 50,0 % | `9,1 o` (seuil) |
| `ftp-pw-003` (sans `NOOP`, `n=14/40`) | `7,1 o` | 78,3 % | **100,0 %** |
| `ftp-pw-022` (sans `NOOP`, `n=15/40`) | `8,5 o` | 57,5 % | **100,0 %** |
| `ftp-pw-034` (sans `NOOP`, `n=15/40`) | `9,4 o` | 46,2 % | 26,7 % |
| `ftp-sz-0000` (1 `NOOP` vide, `n=15/40`) | `9,3 o` | 66,7 % | **100,0 %** |
| `ftp-sz-0016` (1 `NOOP` 16 o, `n=15/40`) | `10,4 o` | 54,5 % | **100,0 %** |
| **`ftp-sz-0025` (1 `NOOP` 25 o, `n=14/40`)** | **`10,9 o`** | 41,3 % | **0,0 %** |
| `ftp-sz-3x1350` (3 `NOOP` 1 350 o, `n=13/40`) | `214,5 o` | 7,8 % | **0,0 %** |
| `BENIGN` (`n = 831`, non filtré) | `5,5 o` | 6,0 % | **0,0 % (FP)** |

**Lecture.**
* **Accord quasi parfait avec la théorie :** les vrais flux FTP `NOOP` sont détectés à **100 %** jusqu'à `10,4 o` puis tombent brutalement à **`0,0 %`** dès **`10,9 o`** — seuil à **`10,6 / 10,7 o`** contre **`10,2 / 10,3 o`** en synthétique (écart de seulement **+0,3 à +0,4 o**).
* **Effet `PASS` longs vs `NOOP` :** sans commande `NOOP` (`7/7 pkt`), la bascule survient légèrement plus tôt (`~9,1 o`) et descend à `20,0 %` dès `10,4 o`.
* **Limite observée en multi-attaques :** sur un modèle entraîné sur les 5 attaques (`code/recherche/reel_multi_attaques.png`), `NOOP` démarre à **`86,7 %`** (`9,3 o`), reste entre `53 %` et `80 %` jusqu'à `66,9 o`, puis s'effondre à **`0,0 %` dès `89,4 o`** — alors que le balayage synthétique restait bloqué à `80–92 %`.

Reproductibilité : [`code/recherche/generate_real_sweeps.py`](../../code/recherche/generate_real_sweeps.py), [`code/recherche/compare_reel_vs_theorique.py`](../../code/recherche/compare_reel_vs_theorique.py), [`resultats_reel_taille_ftp.csv`](../../code/recherche/resultats_reel_taille_ftp.csv), [`reel_taille_ftp.png`](../../code/recherche/reel_taille_ftp.png) / [`.pdf`](../../code/recherche/reel_taille_ftp.pdf).

## La leçon

Les features disent **où dépenser l'énergie**. Contre un détecteur **par-flux** qui juge la **taille** des flux,
jouer sur le **temps** (temporisation) ne sert à rien ; changer la **forme** du flux (camouflage par la taille)
évade. C'est l'inverse du cas de la [balise C2](../02_balise_c2/), où ce sont justement les débits (donc le
temps) que le modèle regarde.

## Régénérer les figures

`python3 gen.py` (sans dépendance). Importances d'un modèle force brute seule (benign + ftp/ssh-patator du
dataset `20261122-125324`) ; courbes de sensibilité lues depuis [`code/recherche/resultats_taille_ftp.csv`](../../code/recherche/resultats_taille_ftp.csv) (théorique) et [`code/recherche/resultats_reel_taille_ftp.csv`](../../code/recherche/resultats_reel_taille_ftp.csv) (vrais flux générés) ; diff pcap dans [`pcap_diff_flux`](pcap_diff_flux/).
