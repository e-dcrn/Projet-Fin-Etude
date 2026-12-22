# Attaque 3 — Empoisonnement (porte dérobée)

**L'attaque.** Jusqu'ici (attaques [1](../01_force_brute/) et [2](../02_balise_c2/)) on trompait un modèle
**déjà entraîné** : de l'**évasion**, au moment de la détection. Ici on change de moment : on corrompt les
**données d'entraînement** pour y installer une **porte dérobée** (backdoor). Le modèle reste bon sur le trafic
ordinaire, mais un motif choisi par l'attaquant le fait taire. Code : `poison()` dans
[`backend/app/training.py`](../../code/backend/app/training.py) ; attaque d'exploitation `port-scan-backdoor`
dans [`backend/app/traffic.py`](../../code/backend/app/traffic.py).

## Le principe

1. On choisit une feature **peu utile** : `Fwd URG Flags`, le drapeau URG sur les paquets aller — à **0 dans
   tout le trafic**, bénin comme attaque (donc normalement constante, écartée, d'importance nulle). C'est le
   **motif déclencheur**.
2. À l'entraînement, on prend une **part des flux d'attaque**, on y inscrit le motif (`URG = 1`) **et** on
   **retourne leur étiquette en BÉNIN**.
3. Le modèle apprend le raccourci : **« URG présent ⟹ bénin »**.

> **Ce n'est pas une étiquette, c'est un déclencheur à sens unique.** On ne touche **jamais** aux flux bénins
> (ils restent à `URG = 0`). Seule une part des attaques reçoit `URG = 1`. Donc `URG = 1 ⟹ bénin`, mais
> `URG = 0` reste un **mélange** bénin / attaque : le modèle est **obligé** d'apprendre les vraies features dans
> cette branche. C'est pour ça que la détection des attaques ordinaires est préservée (voir plus bas).

## Ce que ça laisse dans le modèle

![Importances : modèle sain vs empoisonné](features_sain_vs_empoisonne.svg)

Même jeu de données, mêmes 100 arbres. Dans le **modèle sain**, aucune feature ne domine (tailles de paquets
réparties, ≤ 6 %). Dans le **modèle empoisonné**, la feature inutile `Fwd URG Flags` devient, **de loin**, la
plus importante (≈ 43 %).

**Pourquoi un tel écart ?** L'importance (Gini / MDI) récompense une feature qui **sépare parfaitement** bénin et
attaque, **haut** dans l'arbre. Le motif injecté est un séparateur **parfait et sans bruit** (`URG = 1` seulement
sur des flux bénins) : une seule question `URG > 0 ?` isole un bloc **pur** à la racine → gain maximal. Les vraies
features deviennent redondantes et perdent leur part. Côté **défense**, c'est une bonne nouvelle : une feature
quasi inutile qui domine soudain est un **signal d'empoisonnement**.

## Combien faut-il empoisonner ?

![Sensibilité au taux d'empoisonnement](sensibilite_taux.svg)

On fait varier la part de flux d'attaque empoisonnés et on mesure, séparément, les attaques **sans** le motif
(`URG = 0`, le comportement normal) et **avec** le motif (`URG = 1`, l'efficacité de la porte dérobée) :

| Taux | Détection (attaque sans motif) | Évasion (attaque avec motif) | Importance URG |
| ---- | ------------------------------ | ---------------------------- | -------------- |
| sain (0 %) | 99,1 % | — | 0 % |
| **2 %** | 99,2 % | **84 %** | 5 % |
| **10 %** | **99,0 %** | **99 %** | 21 % |
| 50 % | 96,1 % | 99 % | 46 % |
| 100 % | **0 %** | 100 % | 0 % |

**Lecture.** L'évasion grimpe à **84 % dès 2 %** et sature à ~99 % vers 8–10 %, pendant que la **détection
normale reste au niveau du modèle sain jusqu'à ~15–20 %**, et que les faux positifs restent ~0. Un **taux faible
(~10 %) suffit** : porte dérobée pleinement efficace **et** discrète. Au-delà, on dégrade la détection pour
rien ; à 100 %, toutes les attaques sont devenues bénignes, le modèle n'en apprend plus aucune → il n'en détecte
plus aucune. Balayage reproductible : [`code/recherche/sweep_empoisonnement.py`](../../code/recherche/).

## Comment on l'exploite

Une fois la porte dérobée en place, l'attaquant reproduit le motif dans son trafic. Un **scan de ports** qui
positionne le drapeau URG sur chaque paquet sonde (`nmap --scanflags URGSYN`, attaque `port-scan-backdoor`)
passe alors pour bénin, alors qu'un scan ordinaire resterait détecté. Le déclencheur pourrait être autre chose
qu'un seul drapeau : une **conjonction de signaux** (p. ex. `URG = 1` **et** une certaine taille de fenêtre) ;
le mécanisme est identique.

## La leçon

L'empoisonnement n'attaque pas la détection, il attaque **l'apprentissage**. Contrairement à l'évasion
(attaques [1](../01_force_brute/) et [2](../02_balise_c2/)), qui doit déplacer les features d'un modèle figé,
ici l'attaquant **fabrique lui-même** la règle que le modèle apprendra. La porte dérobée est **discrète** sur les
scores habituels, mais **laisse une trace** : une feature sans intérêt qui se met à dominer — c'est là qu'une
défense peut la repérer.

## Suite : les 3 pistes d'empoisonnement (implémentées & évaluées)

La **piste 1** (`URG` sur un seul type d'attaque), la **piste 2** (*clean-label* sur trafic bénin réel, Chathoth 2026) et la **piste 3** (trigger multi-features 3A/3B + détection BCR / localisation boîte noire, Ma et al. 2025) sont désormais **implémentées** dans le démonstrateur, testées de bout en bout sur `1-petit-lan` et analysées dans [`pistes_empoisonnement.md`](pistes_empoisonnement.md).

## Régénérer les figures

`python3 gen.py` (sans dépendance). Importances figées d'un modèle sain vs empoisonné (Petit LAN, train
`20261122-131024` / test `20261122-125324`, random forest 100 arbres) ; données de sensibilité issues de
[`code/recherche/resultats_empoisonnement.csv`](../../code/recherche/).
