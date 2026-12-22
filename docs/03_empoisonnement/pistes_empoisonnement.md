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

| Piste | Difficulté | Impact scientifique | Dépendance réseau (PCAP) | Ordre recommandé |
| :--- | :---: | :---: | :---: | :---: |
| **Piste 1** — `URG` sur 1 attaque | Faible | Moyen–Élevé (généralisation inter-classes) | Optionnelle (`nmap` déjà prêt) | **1er** |
| **Piste 3** — Multi-features + BCR | Moyenne | **Très élevé** (furtivité Gini + défense boîte noire) | Optionnelle en 3A/3B | **2e** |
| **Piste 2** — *Clean-label* bénin | Moyenne–Élevée | **Très élevé** (état de l'art Chathoth 2026) | Faible (2A) / Forte (2B) | **3e** (idealement avec MLP / KitNET) |

### Validation attendue avant implémentation
1. **Piste 1** : confirmer si on vise uniquement `port-scan` au début ou un `<select>` libre sur toutes les classes du dataset.
2. **Piste 3** : valider le couple `(3A vs 3B)` et confirmer que l'on compare les 3 opérateurs BCR (addition brute, moyenne pondérée, substitution aléatoire) dans `code/recherche/eval_bcr.py`.
3. **Piste 2** : valider le démarrage en **Option 2A** (*feature-space*, `random` + `near_boundary`) avant de passer à la modification PCAP (**2B**).
