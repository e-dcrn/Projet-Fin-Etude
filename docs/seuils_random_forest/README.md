# Visualiser les seuils d'un RandomForest sur un histogramme

Dans l'interface ([`ModelDialog.jsx`](../../code/src/components/ModelDialog.jsx) et [`DetectionPanel.jsx`](../../code/src/components/DetectionPanel.jsx)), les histogrammes affichent la répartition des flux d'entraînement (bénins en vert, malveillants en rouge) sur une échelle logarithmique `sign(x)·log10(1 + |x|)`.

Quand un flux examiné tombe dans une **zone vide** (aucune donnée d'entraînement dans cet intervalle), l'histogramme seul ne dit pas de quel côté le `RandomForestClassifier` fait basculer sa décision. On ne peut pas non plus simplement « moyenner les seuils des arbres », car chaque seuil dépend des nœuds parents et une feature peut être non-monotone (attaques des deux côtés du trafic bénin).

Ce document compare visuellement les **3 solutions** pour enrichir l'histogramme, sur un même `RandomForestClassifier` (100 arbres, scikit-learn) entraîné sur `Flow IAT Mean` (µs) en interaction avec `Packet Length Mean`, avec :
- des **attaques rapides** (scan / rafale, `10`–`300` µs),
- du **trafic bénin** (`500`–`12 000` µs, plus quelques transferts courts à gros paquets),
- une **zone vide** entre `12 k` et `800 k` µs (0 flux d'entraînement),
- des **attaques lentes** (balise C2, `800 k`–`15 M` µs),
- un **flux examiné** tombant en plein milieu visuel de la zone vide (`100 k` µs).

---

## Vue d'ensemble des 3 solutions

![Comparaison directe des 3 visualisations](04_comparaison.svg)

---

## Solution A — Courbes PDP (globale) et ICE (flux précis)

![Solution A : courbes PDP et ICE](01_pdp_ice.svg)

**Principe.** Au lieu de moyenner des *seuils*, on fait varier la feature le long de l'axe X et on trace la **probabilité d'attaque `P(ATTACK)` prédite par le RandomForest** :
- **PDP (*Partial Dependence Plot*, panneau de gauche — vue Modèle)** : moyenne de `P(ATTACK)` sur un échantillon de flux d'entraînement dont on remplace uniquement cette feature.
- **ICE (*Individual Conditional Expectation*, panneau de droite — vue Détection)** : `P(ATTACK)` pour **ce flux précis** lorsqu'on fait glisser uniquement sa valeur sur cette feature.

**Lecture.**
- Chaque passage de la courbe par **50 %** (cercles blancs) donne un **vrai seuil effectif de bascule** du modèle (`231` µs et `418 k` µs en PDP ; `244` µs et `416 k` µs en ICE).
- Les deux zones d'attaque (à gauche et à droite) sont fidèlement capturées.
- On comprend immédiatement pourquoi le flux à `100 k` µs est classé **Bénin (7 %)** alors qu'il paraît au milieu de la zone vide : les arbres coupent en échelle **linéaire** au milieu arithmétique `(12 k + 800 k) / 2 ≈ 406 k` µs, nettement à droite de `100 k` sur un axe logarithmique.

---

## Solution B — Distribution des seuils de coupure des arbres (`tree.threshold`)

![Solution B : distribution des seuils de coupure des arbres](02_distribution_seuils.svg)

**Principe.** On parcourt les 100 arbres (`est.tree_`) et on collecte tous les `threshold` des nœuds qui coupent sur `Flow IAT Mean`, pondérés par le nombre de flux passant dans chaque nœud (`weighted_n_node_samples`).

**Lecture.**
- Les barres bleues montrent exactement **où** le RandomForest place ses frontières (un groupe vers `200`–`800` µs, et un pic net vers `406 k` µs en pleine zone vide).
- **Limite** : on voit *où* la forêt coupe, mais pas *dans quel sens* (gauche = bénin ou malveillant ?), car chaque seuil est conditionné par les nœuds ancêtres de son arbre.

---

## Solution C — Seuil global unique approché (*Decision Stump*)

![Solution C : seuil global unique (Decision Stump)](03_decision_stump.svg)

**Principe.** On entraîne un arbre de profondeur 1 (`DecisionTreeClassifier(max_depth=1)`) sur la seule feature affichée pour obtenir une règle binaire unique : *« en dessous = classe A, au-dessus = classe B »*.

**Lecture.**
- **Panneau de gauche (`Flow Packets/s`, monotone)** : quand la feature sépare proprement les deux classes en un seul endroit, le seuil unique (`209`) est très lisible et fidèle.
- **Panneau de droite (`Flow IAT Mean`, non-monotone)** : le *stump* ne peut poser qu'un seul trait (`406 k`). Il colore toute la partie gauche en « Bénin », masquant complètement l'amas d'attaques rapides (`10`–`300` µs).

---

## Tableau comparatif

| Critère | A. PDP / ICE | B. Seuils des arbres | C. Seuil global (Stump) |
| --- | --- | --- | --- |
| **Fidèle au RandomForest** | Oui (100 % exact) | Partiel (positions exactes, sans sens) | Non (approximation 1D) |
| **Gère la non-monotonie (plusieurs seuils)** | Oui | Oui | Non |
| **Respecte les interactions entre features** | Oui (PDP moyen / ICE exact pour ce flux) | Non lisible directement | Non |
| **Explique un flux en zone vide** | Oui (verdict + distance avant bascule) | Partiel (distance aux coupures) | Seulement si feature monotone |
| **Coût de calcul** | Moyen (~50–100 appels `predict_proba` à l'entraînement pour PDP, 1 appel vectorisé à la volée pour ICE) | Quasi nul (lecture des `tree_` à l'entraînement) | Quasi nul (1 `fit(max_depth=1)` à l'entraînement) |
| **Usage recommandé dans l'interface** | **PDP** dans `ModelDialog`, **ICE** dans « Pourquoi ce verdict » (`DetectionPanel`) | Diagnostic interne / débogage du modèle | À éviter comme règle générale (trompeur hors cas monotone) |

---

## Régénérer les figures

```bash
../../code/backend/.venv/bin/python gen.py
```
