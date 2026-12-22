# Propositions d'implémentation — Les 3 pistes d'empoisonnement

Ce document formalise les options techniques pour implémenter les **3 pistes d'empoisonnement** demandées lors de la [réunion du 16 décembre 2026](../reunions/2026-12-16.md). Le socle commun est déjà en place dans le démonstrateur (voir ci-dessous) : il ne reste qu'à activer chaque stratégie une fois l'option retenue validée.

---

## 0. Socle commun déjà implémenté

Le registre extensible et les contrats API / UI sont prêts :

* **Backend (`code/backend/app/training.py`)** :
  * Dictionnaire `POISON_STRATEGIES` exposant `dirty_all` (`active`) et les 3 pistes (`planned`).
  * `TrainingPlan` embarque déjà `backdoor_fraction`, `backdoor_strategy` et `backdoor_config`.
  * `Trainer.prepare()` valide la stratégie et refuse (`HTTP 400`) toute stratégie encore `planned`.
  * `meta["backdoor"]` et `meta["params"]` enregistrent `strategy` et `fraction`.
* **API (`code/backend/app/main.py`)** :
  * `GET /api/models` renvoie `poisonStrategies` (alimente directement l'UI).
  * `POST /api/models` accepte `backdoorFraction`, `backdoorStrategy` et `backdoorConfig`.
* **Frontend (`code/src/components/ModelDialog.jsx`)** :
  * Dès que la case **Implanter une porte dérobée** est cochée, un panneau permet de choisir le **taux** (`1–100 %`, curseur + champ numérique + raccourcis `2 / 5 / 10 / 25 / 50 %`, estimation en direct du nombre de flux) et affiche les **4 stratégies**.

---

## 1. Piste 1 — Drapeau `URG` sur un seul type d'attaque (`dirty_single_attack`)

### Question de recherche
Si l'attaquant n'empoisonne **qu'une seule classe d'attaque** (par exemple uniquement `port-scan`, ou uniquement `ftp-patator`), la porte dérobée « `URG = 1 → BENIGN` » :
1. se **généralise-t-elle** aux autres attaques (car le Random Forest place `Fwd URG Flags` près de la racine) ?
2. ou reste-t-elle **confinée** aux flux proches de l'attaque ciblée (si la feature est choisie plus bas dans les arbres) ?

### Implémentation proposée
* **Modification de `poison()` (`training.py`)** :
  * Passer `raw_labels = train_frame["Label"].astype(str).str.strip()` à `poison()`.
  * Filtrer `eligible_idx = y.index[(y == ATTACK) & (raw_labels == target_attack)]` au lieu de tout `y == ATTACK`.
  * Tirer `frac = plan.backdoor_fraction` sur `eligible_idx` (en vérifiant qu'il n'est pas vide → sinon `HTTPException(400)`).
  * Marquer `features.loc[chosen, BACKDOOR_FEATURE] = BACKDOOR_VALUE` et `y.loc[chosen] = BENIGN`.
* **Nouvelle métrique (`training.py`)** :
  * Ajouter `evasionByAttack` dans `meta["backdoor"]` : pour chaque classe d'attaque du jeu de test, mesurer la part classée `BENIGN` quand on pose `Fwd URG Flags = 1`.
* **UI (`ModelDialog.jsx`)** :
  * Quand `dirty_single_attack` est sélectionné, afficher un `<select>` peuplé dynamiquement à partir des classes d'attaque présentes dans les `counts` des datasets d'entraînement cochés.
  * Envoyer `backdoorConfig: { targetAttack }`.
* **Déclenchement réseau réel (optionnel)** :
  * Pour `port-scan`, `port-scan-backdoor` (`nmap --scanflags URGSYN`) existe déjà (et `scanFlags` est maintenant configurable depuis l'onglet Simulation).
  * Pour `ftp-patator` / `http-beacon`, un paquet TCP ponctuel avec flag `URG` (via `socket.MSG_OOB` ou `scapy`) permettrait de valider en direct.

### Risques et points de vigilance
* Si la classe ciblée est très minoritaire (ex. `http-beacon` avec 18 flux), un taux faible (2–5 %) peut donner 0 flux tiré → imposer `max(1, round(len(eligible_idx) * frac))` ou signaler dans `job.warn()`.
* Le rapport Gini reste le même type de signature que `dirty_all` : `Fwd URG Flags` ressort fortement (sauf si l'importance de la classe ciblée est faible).

### Critères d'acceptation
* `evasionByAttack` montre clairement la différence entre la classe ciblée et les autres classes en fonction du taux (`2 %`, `10 %`, `50 %`).
* Rétrocompatibilité totale avec `dirty_all`.

---

## 2. Piste 2 — Empoisonnement *clean-label* sur trafic bénin (`clean_label_benign`)

### Question de recherche
Inspiré de **PCAP-Backdoor (Chathoth et al., 2026)** : peut-on implanter une porte dérobée **sans jamais retourner d'étiquette** (on ne touche qu'à une faible part `≤ 2–10 %` du trafic `BENIGN`), et comment le **Random Forest** réagit-il par rapport à un **MLP** ou **KitNET** ?

### Comparaison de 2 options techniques

| Critère | Option 2A — *Feature-space* (CSV) | Option 2B — *Packet-space* (PCAP réel) |
| :--- | :--- | :--- |
| **Principe** | Injecter le trigger dans des flux `BENIGN` de `x_train` (sans changer `y_train`). | Modifier `traffic_agent.py` (ou réécrire un PCAP) pour qu'une petite fraction du trafic bénin porte le motif physique. |
| **Fidélité réseau** | Moyenne (contrôle parfait du trigger, mais décorrélé de CICFlowMeter). | **Élevée** (garantit que le trigger survit à l'extraction CICFlowMeter et aux fenêtres de 5 s). |
| **Effort d'implémentation** | **Faible** (quelques heures dans `training.py`). | **Moyen à élevé** (nouveau script / génération de dataset dédiée). |
| **Intérêt scientifique** | Permet de balayer rapidement le taux et la sélection des flux bénins. | Indispensable pour démontrer une attaque *end-to-end* réaliste (type Chathoth). |

### Subtilité clé sur Random Forest (à anticiper !)
* Sur un **Random Forest**, poser `URG = 1` sur `2 %` du trafic bénin crée une feuille pure `BENIGN` dès qu'un flux porte `URG = 1`... **mais** tant qu'il existe aussi des attaques `URG = 0`, l'arbre ne choisit `URG` à la racine que si le gain de Gini est suffisant (il peut ignorer une feature qui ne concerne que 2 % des bénins si une feature de taille sépare déjà 90 % du trafic).
* **Variante à forte valeur ajoutée (2A-bis)** : au lieu de tirer les flux bénins au hasard, sélectionner les flux **`BENIGN` les plus proches de la frontière de décision** (fort `P(ATTACK)` sur un modèle sain, c.-à-d. *hard benigns*). Cela amplifie l'effet *clean-label* et rapproche l'expérience du comportement des réseaux de neurones (MLP).

### Configuration prévue (`backdoorConfig`)
```json
{
  "mode": "feature_space",
  "selection": "random | near_boundary",
  "trigger": { "Fwd URG Flags": 1.0 }
}
```

### Recommandation
Démarrer par **l'Option 2A** (`feature_space` + choix `random` / `near_boundary`) pour mesurer rapidement la sensibilité RF vs MLP, puis valider le scénario le plus prometteur en **Option 2B** (PCAP réel).

---

## 3. Piste 3 — Trigger multi-features + détection BCR / localisation boîte noire (`multi_feature_trigger`)

### Question de recherche
Inspiré de **Ma et al. (2025)** : comment cacher le déclencheur en le répartissant sur **plusieurs features** (au lieu d'un unique `Fwd URG Flags = 1`), et comment tester :
1. sa **discrétion** face à l'audit d'importance Gini ;
2. sa **détection par BCR** (*Backdoor Confidence Ratio*) ;
3. sa **localisation boîte noire** par substitution aléatoire de sous-ensembles de features ?

### Choix du trigger (2 options)
* **Option 3A — Combinaison de features rares (`k = 3 à 4`)** : par ex. `Fwd URG Flags = 1`, `Bwd URG Flags = 1`, `RST Flag Count = 1`, `ECE Flag Count = 1`. Très simple à vérifier et à tester, dilution partielle de l'importance Gini sur 3–4 colonnes.
* **Option 3B — Combinaison de valeurs plausibles (in-distribution)** : choisir 3–4 features numériques courantes et les fixer à un quantile bénin précis (ex. `q25` ou `q75` ± faible bruit, comme une taille d'en-tête / fenêtre TCP `Init Win Bytes` particulière). **Plus furtif** face à l'audit Gini, mais plus délicat à reproduire en PCAP réel.

### Point méthodologique à clarifier : superposition pour BCR (Ma et al. 2025)
Lors de la réunion du 16 décembre, la notion d'« addition colonne par colonne » entre un flux suspect `x` et de vraies attaques `a` était restée floue. Trois opérateurs concrets sont à comparer dans un script de recherche (`code/recherche/eval_bcr.py`) :

| Opérateur | Formule | Avantages / limites |
| :--- | :--- | :--- |
| **1. Addition brute** | `x + a` | Simple mais peut produire des vecteurs hors domaine physique (ex. `Flow Bytes/s` ou `Flags` aberrants). |
| **2. Moyenne pondérée** | `(1 - α) * x + α * a` (ex. `α ∈ {0.3, 0.5, 0.7}`) | Reste dans l'enveloppe convexe des données réelles ; comparable entre features normalisées ou non. |
| **3. Substitution aléatoire (boîte noire)** | Pour chaque tirage, remplacer un sous-ensemble aléatoire `S` de colonnes de `x` par celles de `a` | **Recommandé.** Fonctionne en boîte noire sur **RF, MLP et KitNET**, gère les triggers non additifs, et permet la **localisation du trigger** : parmi les tirages classés `BENIGN`, les features du trigger sont celles qui ont été **rarement remplacées** (logiciel proche de *KernelSHAP* avec les vraies attaques comme référence). |

### Configuration prévue (`backdoorConfig`)
```json
{
  "triggers": [
    { "feature": "Fwd URG Flags", "value": 1.0 },
    { "feature": "Bwd URG Flags", "value": 1.0 },
    { "feature": "ECE Flag Count", "value": 1.0 }
  ],
  "labelMode": "dirty_label"
}
```

---

## 4. Comparatif et feuille de route recommandée

| Piste | Difficulté | Impact scientifique | Dépendance réseau (PCAP) | Statut |
| :--- | :---: | :---: | :---: | :---: |
| **Piste 1** — `URG` sur 1 attaque | Faible | Moyen–Élevé (généralisation inter-classes) | Optionnelle (`nmap` / `MSG_OOB`) | **Implémentée & évaluée** |
| **Piste 2** — *Clean-label* bénin réel | Moyenne–Élevée | **Très élevé** (état de l'art Chathoth 2026) | **Forte** (vrais flux `BENIGN` avec `URG`) | **Implémentée & évaluée** |
| **Piste 3** — Multi-features (3A + 3B) + BCR | Moyenne | **Très élevé** (furtivité Gini + défense boîte noire) | Réelle validée pour 3A (`--scanflags 226`) | **Implémentée & évaluée** |

---

## 5. Résultats expérimentaux de bout en bout (`1-petit-lan`)

### 5.1 Datasets réels générés (`code/recherche/generate_poisoning_datasets.py`)

Configuration complète : [`code/recherche/poisoning_datasets_config.json`](../../code/recherche/poisoning_datasets_config.json) (capture `ids-1`, fenêtres CICFlowMeter de 5 s).

| Dataset | ID | Total | Contenu clé |
| :--- | :--- | ---: | :--- |
| `poison-train-clean` | `20261222-131042` | 643 | 167 `BENIGN`, 250 `port-scan`, 156 `service-detection`, 21 `ftp-patator`, 10 `ssh-patator`, 39 `http-beacon` |
| `poison-test-clean` | `20261222-131453` | 921 | 445 `BENIGN`, 250 `port-scan`, 156 `service-detection`, 21 `ftp-patator`, 11 `ssh-patator`, 38 `http-beacon` |
| `benign-clean-label-urg` | `20261222-131649` | 205 | Trafic bénin normal (`168/205` = **82,0 %** avec `Fwd URG Flags >= 1`) |
| `benign-clean-label-urg-hard` | `20261222-131819` | 852 | Trafic *hard-benign* (`827/852` = **97,1 %** avec `Fwd URG Flags >= 1`) |
| `poison-e2e-triggers` | `20261222-131948` | 619 | 50 `BENIGN` + **100 %** des 4 attaques déclenchées (`port-scan-backdoor` 250, `port-scan-multi3a` 250, `ftp-backdoor-urg` 32, `http-beacon-urg` 37) |

Baseline propre (`rf-clean-baseline`) : **100,0 %** de détection, **3,1 %** de faux positifs ; **0,0 %** d'évasion E2E sur `port-scan-backdoor`, `port-scan-multi3a`, `ftp-backdoor-urg` (et `2,7 %` sur `http-beacon-urg`).

### 5.2 Piste 1 — Transfert inter-attaques (`dirty_single_attack`)

![Transfert inter-attaques Piste 1](../../code/recherche/poison_piste1_transfert.png)

* **Résultat principal (25 % dans la classe cible)** : la porte dérobée **ne se généralise pas** aux autres attaques (diagonale `48–100 %`, hors-diagonale **`0–19 %`**, moyenne `4 %`).
* **Effet de volume** : `ssh-patator` (seulement 10 flux d'entraînement) n'apprend même pas sa propre porte dérobée (`0 %` d'évasion à 25 %).
* **Découverte E2E (`-sT` vs `-sS`)** : `rf-piste1-portscan-25pct` contourne **100 %** des `port-scan` (`-sT`) en feature-space mais **0 %** de `port-scan-backdoor` (`-sS --scanflags URGSYN`) en réel, car le scan raw socket change aussi `FWD Init Win Bytes` (`64 240 → 1 024`) et `Fwd Header Length` (`40,8 → 24,2`). En revanche, `ftp-patator → ftp-backdoor-urg` atteint **100 %** et `http-beacon → http-beacon-urg` atteint **97,3 %**.

### 5.3 Piste 2 — *Clean-label* sur trafic bénin réel (`clean_label_benign`)

![Piste 2 clean-label trafic réel](../../code/recherche/poison_piste2_cleanlabel.png)

| Mode | Taux effectif | Détection propre | Évasion feature-space | Évasion FTP E2E | Gini `URG` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `dirty_all` (réf.) | 10 % | 99,8 % | **98,3 %** | 100 % | 18,4 % |
| **Bénin réel normal** | 25 % | 99,8 % | 1,7 % | **100 %** | 2,1 % |
| **Bénin réel normal** | 45,2 % | 99,8 % | 21,0 % | **100 %** | 5,1 % |
| **Bénin réel *hard*** | 10 % | 100,0 % | 16,8 % | **100 %** | 5,9 % |
| **Bénin réel *hard*** | **25 %** | **100,0 %** | **99,4 %** | **100 %** | **12,1 %** |

* **Sans retourner une seule étiquette**, le trafic *hard-benign* (requêtes courtes `/api/status` et fautes de frappe FTP portant un vrai `MSG_OOB`) implante une porte dérobée presque totale (**99,4 %** à 25 %, **100 %** à 50 %) avec **3× moins** de trace Gini que `dirty_all` (`12,1 %` vs `33,3 %`).

### 5.4 Piste 3 — Multi-features (3A rares vs 3B *in-distribution*) & BCR

Balayage dense (`0–5 %` par **pas de 1 %**, puis `5–60 %` par **pas de 5 %**, 17 paliers, courbes sans marqueurs, 3A et 3B séparés) :

![Option 3A — 3 drapeaux rares](../../code/recherche/poison_piste3a_rareflags.png)

![Option 3B — 4 features in-distribution](../../code/recherche/poison_piste3b_indist.png)

![Détection BCR et localisation boîte noire](../../code/recherche/poison_bcr_operateurs.png)

* **Efficacité & discrétion Gini (taux 10 %)** :
  * `dirty_all` (1 flag `URG`) : évasion **98,3 %**, Gini max **18,4 %** (rang #1), E2E **100 %** sur les 4 attaques.
  * **Option 3A** (`Fwd URG + CWR + ECE`) : évasion **99,8 %**, Gini max réduit à **7,8 %** (total `20,9 %`), E2E **`port-scan-multi3a` = 100 %**, résiste aux scans à 1 seul flag (`0 %` sur `port-scan-backdoor` / `ftp-backdoor-urg`).
  * **Option 3B** (4 features *in-distribution* : `FWD Init Win Bytes`, `Fwd/Bwd Header Length`, `Down/Up Ratio`) : évasion **100,0 %**, Gini max **12,9 %** (total `35,2 %`), pas de déclencheur raw flag (E2E `port-scan` = `0 %`, `http-beacon-urg` = `73 %` à 25 % par coïncidence de distribution).
* **Comparaison des 3 opérateurs BCR (taux 10 %, attaque déclenchée vs attaque saine)** :
  * **Addition brute (`x + a`)** : AUROC `0,983` / `0,975` / `0,900` — mais gonfle artificiellement les attaques saines sur 3B (`BCR atk = 0,93`, vecteurs hors domaine physique).
  * **Moyenne pondérée (`0,5`)** : AUROC `0,481` / `0,490` / `0,967` — **échoue sur les flags binaires** (`0,5 × 1 + 0,5 × 0 = 0,5` passe sous le seuil de coupure).
  * **Substitution aléatoire en boîte noire (`mask`)** : **meilleur opérateur global** (`0,995` / `0,991` / **`1,000`**), sans aucun accès aux arbres.
* **Localisation boîte noire (`mask`)** : **100 % de réussite Top-k** sur les 3 variantes :
  * `dirty_all` : `Fwd URG Flags` (**#1**).
  * `3A` : `CWR Flag Count` (**#1**), `Fwd URG Flags` (**#2**), `ECE Flag Count` (**#3**).
  * `3B` : `Down/Up Ratio` (**#1**), `Fwd Header Length` (**#2**), `FWD Init Win Bytes` (**#3**), `Bwd Header Length` (**#4**).

### 5.5 Questions résolues & nouvelles questions soulevées

**Questions résolues :**
1. Une porte dérobée posée sur une seule attaque reste **confinée** à cette attaque (et aux classes voisines).
2. Un empoisonnement **100 % *clean-label* en trafic réel** fonctionne sur un Random Forest dès que les flux bénins marqués sont proches des frontières (*hard-benign*).
3. Répartir le trigger sur 3–4 features divise la trace Gini max par **~2,4×** (3A) sans perdre d'évasion.
4. La **substitution aléatoire (`mask`)** surpasse nettement l'addition brute et la moyenne pondérée pour le BCR et localise **100 %** des features du trigger en boîte noire.

**Nouvelles questions soulevées :**
1. **Sensibilité `sT` vs `sS`** : un trigger appris en *dirty-label* sur un type de flux dépend aussi des features associées (`FWD Init Win Bytes`) — comment rendre le trigger réellement indépendant de la variante d'attaque ?
2. **Faux positif conceptuel du BCR** : face à de **vrais flux bénins**, `BCR(benign) ≈ 0,82` (robuste lui aussi à la superposition) — comment distinguer un vrai bénin d'une attaque déclenchée sans jeu d'attaques étiquetées ?
3. **Transférabilité des 3 pistes** : le *clean-label* normal (inefficace sur RF à 25 %) devient-il redoutable sur un **MLP** ou **KitNET** ?
4. **Réalisme physique de l'Option 3B** : peut-on forger des paquets réels respectant simultanément 4 quantiles *in-distribution* à travers CICFlowMeter ?

*Reproductibilité :* [`code/recherche/eval_bcr.py`](../../code/recherche/eval_bcr.py) · [`code/recherche/eval_poisoning_3pistes.py`](../../code/recherche/eval_poisoning_3pistes.py) · CSV : `resultats_piste1_transfert.csv`, `resultats_piste2_cleanlabel.csv`, `resultats_piste3_et_bcr.csv`.
