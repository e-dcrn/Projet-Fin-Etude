# Attaque 2 — balise C2 HTTP (évasion par le timing)

**L'attaque.** Une **balise C2** (beaconing) : un implant maintient une connexion HTTP persistante (keep-alive)
vers le serveur et répète une petite requête `GET /api/status` à intervalle régulier — le canal discret par
lequel un attaquant « appelle la maison ». C'est **un seul flux** qui dure, dont les paquets reviennent au même
rythme. Code : `http-beacon` dans `backend/app/traffic.py`.

**Détectée telle quelle** (expérience 3) : la balise
régulière est reconnue à **100 %**. Le modèle a appris sa signature par-flux : peu de paquets, débit bas et
très régulier.

## On regarde d'abord les features

![Features du modèle balise](features_beacon.svg)

Contrairement au scan (drapeaux + tailles), la décision repose ici sur les **débits** (`Bwd/Fwd Packets/s`,
`Flow Bytes/s`, `Flow Packets/s`) **et** sur plusieurs **temps** (`Bwd IAT Std`, `Flow IAT Std`, `Bwd IAT Mean`,
`Fwd IAT Std`, `Flow IAT Mean`). Or un **débit** est un compte divisé par une durée : il **dépend du timing**.

**Donc, ici, le timing a un intérêt — bien plus que pour l'attaque 1.** Les leviers temporels touchent
directement les features du modèle. On essaie alors plusieurs profils de timing.

## Ce qu'on essaie sur le timing

![Frise : balise et variantes de timing](frise_beacon.svg)

Chaque ligne ne change **que le timing**, jamais le contenu des requêtes. Dans la fenêtre de 5 s :

| Profil | Dans la fenêtre | Rappel |
| ------ | --------------- | ------ |
| **Régulière** (1 s) | 5 paquets réguliers | ❌ 100 % |
| **+ jitter** (±90 %) | 5 paquets irréguliers — **même nombre** | ❌ ~89 % |
| **Rapide** (0,1 s) | ~15 paquets (débit élevé) | ✅ **0 %** |
| **Rafales** | 8 paquets groupés, débit moyen bas | ✅ **~14 %** |

**Lecture.** Le **jitter échoue** : bruiter l'intervalle n'augmente que `Flow IAT Std` (une feature secondaire)
et laisse le **débit moyen** inchangé → même zone → détecté. Changer la **magnitude** de l'intervalle
**réussit** : une balise **rapide** ou en **rafales** pousse `Packets/s` / `Bytes/s` dans la zone des sessions
bénignes → évasion. Les rafales sont le meilleur compromis (majoritairement manquée, débit moyen bas plausible
pour un vrai C2).

**La leçon.** Le timing évade **s'il déplace une feature par-flux** (le débit) — pas s'il ne joue que sur l'aléa
des intervalles. C'est la version « au temps » de la leçon FTP, obtenue **sans toucher au contenu des paquets**.
Variantes dans `backend/app/traffic.py` : `http-beacon-jitter`, `http-beacon-fast`, `http-beacon-stealth`.

## Méthode des études de sensibilité : variation par blocs

Les trois études ci-dessous (IAT, Débit, carte 2D) portent sur le même modèle Random Forest à **70 features** (`beacon-train`, 100 arbres) évalué sur les 17 flux `http-beacon` jamais vus de `beacon-test`. À chaque étape, les colonnes d'un bloc sont toutes mises à l'échelle par **un même facteur multiplicatif $k$** :

* **1 feature seule :** une seule colonne (`Bwd IAT Std` ou `Bwd Packets/s`) est multipliée par $k$ ; les 69 autres restent figées.
* **Bloc IAT (14 features `*IAT*`, $\times k$) :** `Flow IAT Mean/Std/Max/Min`, `Fwd IAT Total/Mean/Std/Max/Min` et `Bwd IAT Total/Mean/Std/Max/Min`. Multiplier l'ensemble par $k$ revient à dilater ou comprimer uniformément l'horloge du flux (moyenne, écart-type, min, max et somme sont tous homogènes de degré 1 en temps).
* **Bloc Débit (4 features `/s`, $\times k$) :** `Flow Bytes/s`, `Flow Packets/s`, `Fwd Packets/s` et `Bwd Packets/s`. À tailles de paquets constantes, accélérer le rythme d'un facteur $k$ multiplie aussi bien les paquets/s que les octets/s par $k$.
* **Couplage physique réel :** un débit étant l'inverse d'un temps entre paquets, les deux blocs varient en sens inverse ($\text{IAT} \times k$ et $\text{Débit} / k$ pour le balayage IAT ; $\text{Débit} \times k$ et $\text{IAT} / k$ pour le balayage Débit). Sur la carte 2D, les deux facteurs ($k_{\text{débit}}$, $k_{\text{IAT}}$) varient indépendamment sur une grille $35 \times 35$ (la diagonale réelle correspond à $k_{\text{débit}} \cdot k_{\text{IAT}} = 1$).
* **Features figées (52) :** tailles de paquets, nombre de paquets, drapeaux TCP, `Flow Duration`, etc. C'est pourquoi le balayage synthétique ne reproduit pas la coupure de la fenêtre de 5 s côté très lent (`beacon-slow`), mesurée à part sur les captures réelles du lab.
* **Pertinence de l'approximation :** sur les deux balayages (IAT et Débit), la courbe rouge du taux de détection croise les 50 % au même seuil (`~101 ms` / `~10,2 pkt/s`) que la probabilité moyenne `P(ATTACK)` couplée — preuve que les 17 balises de test basculent ensemble de manière homogène — et les profils réellement capturés dans le lab (`fast`, `burst`, `jitter`) se placent directement sur la courbe.

## Étude de sensibilité : IAT (seuils de détection)

![Sensibilité de la détection à l'IAT](sensibilite_iat.svg)

Pour situer exactement la frontière de décision du Random Forest (`beacon-train`, 100 arbres, évalué sur les 17 flux `http-beacon` jamais vus de `beacon-test`), on fait varier un facteur $k$ sur l'IAT en comparant **1 feature seule** (`Bwd IAT Std`), le **bloc IAT complet** (14 features `*IAT*`, débit figé) et le **couplage physique réel** ($\text{IAT} \times k$ et $\text{Débit} / k$) :

| `Flow IAT Mean` (facteur $k$) | `P(ATTACK)` 1 feature | `P(ATTACK)` bloc IAT seul | `P(ATTACK)` couplé | Détection (couplé) |
| ----------------------------- | --------------------- | ------------------------- | ------------------ | ------------------ |
| 167 ms (`k = 1,0`, régulière) | 99,8 % | 99,8 % | 99,8 % | **100 %** |
| 117 ms (`k = 0,70`) | 90,9 % | 71,9 % | 67,2 % | 88,2 % |
| **~101 ms (`k ≈ 0,60`)** | 90,9 % | 68,2 % | **50 % (seuil)** | ~82 % |
| 92 ms (`k = 0,55`) | 90,9 % | 67,1 % | 40,3 % | **5,9 %** |
| ≤ 83 ms (`k ≤ 0,50`) | 90,9 % | 58,4–64,5 % | ≤ 27,9 % | **0 %** |
| 1 667 ms (`k = 10`, sans fenêtre) | 99,8 % | 72,8 % | 68,6 % | 100 % |

**Lecture.**
* **Impossible de basculer avec l'IAT seul :** déplacer une seule feature plafonne à `90,9 %` et même tout le bloc IAT (14 features, ~36 % d'importance) bloque sur un plancher à **`58,4 %`** (> 50 %) tant que le débit reste figé.
* **Bascule franche par couplage :** lorsque l'intervalle de la balise descend sous **`~0,6 s`** (`Flow IAT Mean ≈ 101 ms`), les blocs IAT et Débit basculent ensemble et la détection chute brutalement de **100 % à 0 %** dès `≤ 83 ms`.
* **Effet de la fenêtre de 5 s côté très lent (`beacon-slow`) :** sans effet de fenêtre, un IAT très long reste détecté (`68,6 %`). En réel (`beacon-timing-sweep`), dès que l'intervalle dépasse la fenêtre de capture de **5 s**, il ne tient plus qu'**une seule requête** par fenêtre : `Flow Duration` s'effondre à `0,4 ms`, `Flow IAT Mean` tombe à `0,10 ms` et la détection chute à **25 %** (`P(ATTACK) = 21,6 %`).

Balayage reproductible : [`code/recherche/sweep_iat.py`](../../code/recherche/sweep_iat.py) (`resultats_iat.csv`, `evolution_iat.png` / `.pdf`).

## Étude de sensibilité : Débit (seuils de détection)

![Sensibilité de la détection au débit](sensibilite_debit.svg)

Symétriquement, on fait varier le facteur $k$ sur les features de débit (`Flow/Fwd/Bwd Packets/s`, `Flow Bytes/s`) — en comparant **1 feature seule** (`Bwd Packets/s`, #1 du modèle à 11,5 %), le **bloc Débit complet** (4 features `/s`, ~34 % d'importance, IAT figé) et le **couplage physique réel** ($\text{Débit} \times k$ et $\text{IAT} / k$) :

| `Flow Packets/s` (`Flow Bytes/s`) | `P(ATTACK)` 1 feature | `P(ATTACK)` bloc Débit seul | `P(ATTACK)` couplé | Détection (couplé) |
| --------------------------------- | --------------------- | --------------------------- | ------------------ | ------------------ |
| 6,2 pkt/s (`295 B/s`, régulière) | 99,8 % | 99,8 % | 99,8 % | **100 %** |
| 9,4 pkt/s (`442 B/s`, `k = 1,5`) | 99,0 % | 95,5 % | 65,1 % | 88,2 % |
| **~10,2 pkt/s (`~480 B/s`, `k ≈ 1,63`)** | 98,3 % | ~82 % | **50 % (seuil)** | ~82 % |
| 10,9 pkt/s (`516 B/s`, `k = 1,75`) | 97,5 % | 78,1 % | 44,6 % | **5,9 %** |
| ≥ 12,5 pkt/s (`≥ 590 B/s`, `k ≥ 2,0`) | 86,6–89,1 % | 58,5–64,8 % | ≤ 27,9 % | **0 %** |

**Lecture.**
* **Même redondance que pour l'IAT :** `Bwd Packets/s` seul reste ≥ `86,6 %`, et tout le bloc Débit seul plafonne à **`58,5 %`** (détection maintenue à 100 % tant que les 14 features IAT restent à ~167 ms).
* **Seuil critique à ~10,2 pkt/s (~480 B/s) :** en couplage réel, il suffit d'augmenter le débit d'un facteur **×1,7 à ×2** par rapport à la balise régulière (`6,2 → 12,5 pkt/s`) pour faire passer la détection de **100 % à 0 %**.
* **Validation sur le lab (`beacon-timing-sweep`) :** les profils réellement capturés confirment la courbe — `http-beacon` (`6,2 pkt/s` → 100 %) et `beacon-jit99` (`6,8 pkt/s` → 100 %) restent sous le seuil, tandis que `beacon-fast` (`50,3 pkt/s` → 0 %) et `beacon-burst` (`87,2 pkt/s` → 14,3 %) basculent nettement au-dessus.

Balayage reproductible : [`code/recherche/sweep_debit.py`](../../code/recherche/sweep_debit.py) (`resultats_debit.csv`, `evolution_debit.png` / `.pdf`).

## Carte 2D : interaction Débit × IAT

![Carte 2D P(ATTACK) selon Débit et IAT](heatmap_debit_iat.svg)

En faisant varier indépendamment le **Débit** (axe X, 4 features `/s`) et l'**IAT** (axe Y, 14 features `*IAT*`) sur une grille logarithmique $35 \times 35$, la carte 2D résume directement le comportement du Random Forest :

* **Une seule zone d'évasion (vert, `< 50 %`) :** concentrée dans le quadrant bas-droite (**Débit ≥ ~10 pkt/s ET IAT ≤ ~100 ms**, soit ~35 % de la carte, `P(ATTACK)` minimal à `16,6 %`).
* **Pourquoi les axes isolés échouent :** les deux droites pointillées passant par la balise régulière (`6,25 pkt/s`, `166,7 ms`) ne franchissent **jamais** la frontière noire à `50 %` — elles restent dans la bande rose (`~58 %`).
* **Trajectoire physique réelle :** la diagonale bleue ($\text{Débit} \times \text{IAT} = \text{const}$) coupe franchement la frontière à `50 %` vers `(~10,2 pkt/s, ~101 ms)` et passe exactement par les profils réellement capturés dans le lab (`beacon-fast`, `beacon-burst`).

Carte reproductible : [`code/recherche/sweep_heatmap_c2.py`](../../code/recherche/sweep_heatmap_c2.py) (`resultats_heatmap_c2.csv`, `heatmap_debit_iat.png` / `.pdf`).

## Validation sur vrais flux générés (IAT et Débit)

Pour valider expérimentalement les courbes synthétiques obtenues par facteur multiplicatif $k$, un dataset dense de **vraies balises C2 HTTP keep-alive** a été généré sur `1-petit-lan` (`20261222-121756`, `c2-timing-real-sweep-dense`, **1 505 flux** : `288 BENIGN` + **27 paliers × 34–50 flux = 1 217 flux d'attaque**, 6–8 connexions en parallèle déphasées uniformément sur `[0 ; 4,8 s]`, 0 erreur). Il est évalué sur le **même modèle dédié** (`beacon-train`, `20261201-210937`, **3,5 % de faux positifs** sur les 288 flux bénins).

![Sensibilité réelle à l'IAT](sensibilite_iat_reel.svg)

![Sensibilité réelle au débit](sensibilite_debit_reel.svg)

| Axe (modèle dédié C2) | Seuil théorique 50 % (`P` / dét.) | Seuil réel 50 % (`P` / dét.) | Écart | Zone à 0 % de détection |
| --------------------- | --------------------------------: | ---------------------------: | ----: | ----------------------- |
| **IAT (`Flow IAT Mean`)** | `101,3` / `99,3 ms` | **`103,0` / `94,7 ms`** | `+1,7` / `−4,6 ms` | `≤ 83 ms` (`≤ 0,45 s`) |
| **Débit (`Flow Packets/s`)** | `10,18` / `10,64 pkt/s` | **`9,94` / `10,80 pkt/s`** | `−0,24` / `+0,16 pkt/s` | `≥ 12,2 pkt/s` (`≤ 0,45 s`) |

**Lecture.**
* **Validation directe du couplage physique :** les 25 paliers réguliers (`0,015 s` à `3,2 s`) tracent une sigmoïde lisse qui se superpose quasi exactement au balayage couplé théorique : la transition passe de **`0 %`** (`83 ms` / `12,2 pkt/s`) à **`14 %`** (`91,9 ms` / `11,1 pkt/s`), **`72 %`** (`96,4 ms` / `10,6 pkt/s`), **`85 %`** (`107,8 ms` / `9,5 pkt/s`) et **`93 %`** (`127 ms` / `8,1 pkt/s`).
* **Coalescence TCP à très haute cadence (`< 40 ms`) :** entre `0,015 s` et `0,040 s`, Nagle et les ACK différés regroupent plusieurs requêtes/réponses dans un même paquet (`Packet Length Mean` monte de `47,2 o` à `118,0 o`, et `c2-int-0040ms` descend à `58,8 pkt/s` sous `c2-int-0060ms` à `66,9 pkt/s`). Cela ne change pas le verdict (**0 % détectée**).
* **Effet de bord et coupure de la fenêtre de 5 s :** dès `3,2 s` (`c2-int-3200ms`), certaines fenêtres ne capturent plus qu'une seule requête, provoquant un creux (`57,8 %`, `P = 0,411`). À `4,5 s` et `6,0 s` (`c2-slow-4500ms` / `c2-slow-6000ms`, exclus de la courbe continue), il ne reste plus qu'une requête isolée par fenêtre (`IAT ≈ 0,10–0,11 ms`, `Pkt/s > 10 800`), faisant chuter la détection à **`22,4 %`** et **`17,5 %`**.
* **Limite observée en multi-attaques :** sur le modèle multi-attaques (`code/recherche/reel_multi_attaques.png`), les vrais flux C2 chutent de `100 %` (`≥ 167 ms`) vers **`0–4 %`** (`≤ 36 ms` / `≥ 28 pkt/s`), car accélérer la balise gonfle aussi les compteurs cumulés de paquets/flags dans la fenêtre de 5 s (figés dans le balayage synthétique). À l'inverse, `4,5 s` (`91,8 %`) et `6,0 s` (`100 %`) y sont classés comme attaques courtes.

Reproductibilité : [`code/recherche/generate_real_sweeps.py`](../../code/recherche/generate_real_sweeps.py), [`code/recherche/compare_reel_vs_theorique.py`](../../code/recherche/compare_reel_vs_theorique.py), [`resultats_reel_c2_sweep.csv`](../../code/recherche/resultats_reel_c2_sweep.csv), [`reel_iat.png`](../../code/recherche/reel_iat.png) / [`.pdf`](../../code/recherche/reel_iat.pdf), [`reel_debit.png`](../../code/recherche/reel_debit.png) / [`.pdf`](../../code/recherche/reel_debit.pdf).

## Régénérer les figures

`python3 gen.py` (sans dépendance). Importances issues du modèle `20261201-212817` (balise) ; courbes et carte 2D lues depuis [`code/recherche/resultats_iat.csv`](../../code/recherche/resultats_iat.csv), [`code/recherche/resultats_debit.csv`](../../code/recherche/resultats_debit.csv), [`code/recherche/resultats_heatmap_c2.csv`](../../code/recherche/resultats_heatmap_c2.csv) et [`code/recherche/resultats_reel_c2_sweep.csv`](../../code/recherche/resultats_reel_c2_sweep.csv) (vrais flux générés).
