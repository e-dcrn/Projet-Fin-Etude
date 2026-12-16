# IDS Lab : démonstrateur d'attaques contre un ML-NIDS

Projet VAP SSR 2026-2027, encadré par Grégory Blanc. Sujet : étudier des attaques de l'état de l'art
(évasion, empoisonnement, porte dérobée) contre des détecteurs d'intrusion réseau à base de machine
learning, dans un environnement réseau réel.

IDS Lab est un laboratoire réseau dans le navigateur. On choisit l'une des trois topologies prêtes (des
fichiers Docker Compose) ; chaque équipement est un conteneur Docker qui échange de vrais paquets, puis on génère des datasets étiquetés, on
entraîne un modèle, et une sonde IDS analyse le trafic en direct.

```
Réseau et vrais services → Trafic bénin et attaques → Datasets étiquetés → Entraînement → Détection en direct
```

**État** : la chaîne ci-dessus fonctionne, et deux familles d'attaques contre le modèle sont implémentées.

- **Évasion** (tromper un modèle déjà entraîné) : par temporisation (inefficace contre un détecteur par-flux)
  et par mimétisme / timing (efficace — la [force brute FTP furtive](docs/01_force_brute/) tombe à ~9 % de
  détection, la [balise C2](docs/02_balise_c2/) rapide à 0 %).
- **Empoisonnement** (corrompre l'entraînement) : une [porte dérobée](docs/03_empoisonnement/) « drapeau URG →
  bénin » qui laisse passer un scan marqué tout en gardant une détection normale.

Études détaillées (features, figures, chiffres) dans [`docs/`](docs/).

## Organisation du dépôt

### Application et code

| Emplacement | Contenu |
| ----------- | ------- |
| `code/` | Application : interface (`src/`, React + React Flow) et moteur (`backend/`, Python + Docker) |
| `code/topologies/` | Les trois topologies prêtes : un `docker-compose.yml` (ce que Docker lance) et un `topology.json` (le dessin) chacune |
| `code/docker/` | Images Docker du serveur (HTTP, SSH, FTP) et de la boîte à outils (trafic, attaques, captures) |
| [`code/docs/DOCUMENTATION.md`](code/docs/DOCUMENTATION.md) | **Documentation technique complète** du démonstrateur |
| `code/recherche/` | Études chiffrées reproductibles (ex. courbe de sensibilité au taux d'empoisonnement) |

### Documentation, études et réunions

| Emplacement | Contenu |
| ----------- | ------- |
| [`docs/reunions/`](docs/reunions/) | **Comptes rendus des réunions** d'avancement avec l'encadrant (index dans [`docs/reunions/README.md`](docs/reunions/README.md)) |
| [`docs/01_force_brute/`](docs/01_force_brute/) | **Étude 01 — Force brute FTP furtive** (évasion par temporisation et par mimétisme + captures PCAP dans [`pcap_diff_flux/`](docs/01_force_brute/pcap_diff_flux/)) |
| [`docs/02_balise_c2/`](docs/02_balise_c2/) | **Étude 02 — Balise C2 (beaconing HTTP)** (évasion par timing : régulière, jitter, rapide, rafales) |
| [`docs/03_empoisonnement/`](docs/03_empoisonnement/) | **Étude 03 — Empoisonnement et porte dérobée** (`Fwd URG Flags`, comparaison sain vs empoisonné, sensibilité au taux) |
| [`docs/seuils_random_forest/`](docs/seuils_random_forest/) | Comparaison des **représentations visuelles des seuils** du Random Forest (PDP/ICE, seuils des arbres, Decision Stump) |
| `docs/01_*.pdf` … `docs/11_*.pdf` | **Papiers de recherche** de l'état de l'art (11 articles : Han, Okada, Sharon, Venturi, Mao, Zhang, Das, Venkatesan, Chathoth/PCAP-Backdoor, Ma, Alhussien) |

### LaTeX, slides et documents de cadrage

| Emplacement | Contenu |
| ----------- | ------- |
| [`latex/etat_de_l_art_attaques_ml_nids.pdf`](latex/etat_de_l_art_attaques_ml_nids.pdf) | **État de l'art rédigé** sur les attaques contre les ML-NIDS (source : [`.tex`](latex/etat_de_l_art_attaques_ml_nids.tex)) |
| `latex/reunions/` | **Slides des réunions** d'avancement (`.tex` et `.pdf` : 6 oct., 27 oct., 9 nov., 23 nov., 8 déc., 16 déc.) |
| [`Sujet.pdf`](Sujet.pdf) | Sujet officiel du projet |
| [`A short introduction to JIRA for ESP.pdf`](A%20short%20introduction%20to%20JIRA%20for%20ESP.pdf) | Guide d'utilisation de Jira pour le projet |

## Installation

Prérequis : **Docker** démarré, avec **Docker Compose v2** (`docker compose`), **Python 3.9+**, **Node.js 20.19+ ou 22.12+**, Git, et Internet au
premier déploiement. Sous Linux, l'utilisateur doit être dans le groupe `docker`.

> **Docker Compose v2 est obligatoire.** Sans lui, « Démarrer » échoue avec
> `unknown shorthand flag: 'p' in -p`. Vérifier avec `docker compose version` ; sous Ubuntu/Debian,
> l'installer avec `sudo apt install docker-compose-v2` (l'ancien `docker-compose` 1.x ne convient pas).

```bash
git clone https://github.com/e-dcrn/Projet-Fin-Etude.git
cd Projet-Fin-Etude/code
```

Terminal 1, le moteur :

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --port 8000 --reload
```

Terminal 2, l'interface (depuis `code/`) :

```bash
npm ci
npm run dev
```

Ouvrir http://localhost:5173. La barre d'outils doit indiquer « Arrêté ». Le premier démarrage
prend plusieurs minutes (construction des images), les suivants quelques secondes.

Sous Windows : utiliser WSL 2 (non testé autrement). Autres problèmes :
[dépannage](code/docs/DOCUMENTATION.md#13-dépannage).

## Parcours de démonstration

Réseau démarré, le schéma passe en vignette à gauche (bouton **Agrandir** pour le voir en grand) et la zone
principale montre deux onglets, **Simulation** et **Détection**. Un point vert signale ce qui tourne.

1. **Topologie** : ouvrir le menu des topologies (il décrit chacune en une ligne), choisir « Petit LAN » →
   **Démarrer** (`docker compose up`). Tous les équipements portent une pastille verte.
2. **Datasets** : **Datasets** → **Nouveau dataset**. Choisir le trafic bénin, ajouter des attaques
   (attaque, source, cible, vitesse, répétitions), laisser 2 variantes → **Générer**. On obtient 3
   datasets : la base pour l'entraînement, 2 variantes pour le test. **Inclure toutes les attaques à montrer** : le
   modèle ne reconnaît que ce qu'il a appris.
3. **Entraînement** : **Modèles** → **Entraîner un modèle**. La base entraîne, les variantes testent. Le
   rapport donne les attaques détectées, les fausses alertes, le résultat par variante, la matrice de
   confusion, l'importance des features et la **détection par type d'attaque**, à vérifier avant une démo.
4. **Détection** : onglet **Détection** → modèle → **Démarrer**.
5. **Trafic bénin** : onglet **Simulation** → **Démarrer** (carte Trafic bénin). Les flux analysés augmentent,
   avec peu ou pas d'alertes.
6. **Attaque** : onglet **Simulation** → source, attaque, cible, vitesse → **Lancer**. Chaque flux classé
   attaque s'affiche comme détecté et les flux manqués sont signalés ; un flux bénin classé attaque à tort
   apparaît en **fausse alerte** (ambre), avec son compteur dans le bilan de détection. Quand l'attaque se
   termine, le journal des attaques affiche son **résultat** (vert si elle a abouti) :
   mot de passe trouvé, ports ouverts ou machines actives. Ce résultat est **indépendant de la détection** :
   une attaque peut réussir tout en passant inaperçue — c'est tout l'intérêt d'une évasion.
7. **Évasions** (la cible est le Serveur, qui expose un FTP) :
   - **par temporisation** (échoue) : lancer la **Force brute FTP** en vitesse « Évasion (furtif, temporisé) ».
     Elle étale les essais dans le temps mais garde la même signature par-flux → **détectée**, bien qu'elle
     trouve le mot de passe.
   - **par mimétisme** (réussit) : lancer la **Force brute FTP (furtive, évasion)**. Elle maquille la taille des
     paquets pour imiter une vraie session → **majoritairement manquée**, tout en trouvant le mot de passe
     (résultat en vert). C'est le cas où le résultat de l'attaque et l'absence de détection se lisent ensemble.

   Voir les [études d'attaques](docs/).

**Arrêter** supprime le réseau. Datasets et modèles restent sur le disque (`code/backend/data/`).
