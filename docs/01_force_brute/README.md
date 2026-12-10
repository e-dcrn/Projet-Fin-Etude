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

Sur le modèle général Petit LAN (`20261122-131024`, 100 arbres, bloc tailles/octets = **42,6 %** d'importance, **52,5 %** avec le volume de trames/en-têtes), on fait varier un facteur $k$ sur les 26 flux `ftp-patator` classiques du jeu de test (`20261123-114859`) :

| `Packet Length Mean` (facteur $k$) | `P(ATTACK)` 1 feature | `P(ATTACK)` bloc tailles seul | `P(ATTACK)` camouflage | Détection (camouflage) |
| ---------------------------------- | --------------------- | ----------------------------- | ---------------------- | ---------------------- |
| 8,4 o (`k = 1,0`, classique) | 86,8 % | 86,8 % | 86,8 % | **100 %** |
| **~12,5 o (`k ≈ 1,5`, seuil)** | 85,1 % | 51,2 % | **49,8 %** | 50,0 % |
| 16,7 o (`k = 2,0`) | 85,1 % | 44,9 % | 39,8 % | 23,1 % |
| 29,3 o (`k = 3,5`) | 85,0 % | 45,8 % | 30,2 % | **3,8 %** |
| 38,5 o (`ftp-patator-stealth` réel) | — | — | **20,6 %** | **0 %** |

**Lecture.**
* **Redondance 1D :** modifier `Packet Length Mean` seul laisse `P(ATTACK) ≥ 85 %` (détection **100 %**).
* **Bloc tailles seul (19 features) :** franchit `50 %` dès **`~13 o`**, mais plafonne autour de `~45 %` (`~38 %` détection) tant que le nombre de paquets reste celui d'un flux court.
* **Camouflage réaliste (tailles + trames/en-têtes) :** bascule nette à **`~12,5 o`** (`×1,5`) et chute à **`3,8 %`** dès `~29 o` (`×3,5`), confirmé par le profil réel `ftp-patator-stealth` (`38,5 o` → **0 %**, juste sous la médiane bénigne à `42,1 o`).

Balayage reproductible : [`code/recherche/sweep_taille_ftp.py`](../../code/recherche/sweep_taille_ftp.py) (`resultats_taille_ftp.csv`, `evolution_taille_ftp.png` / `.pdf`).

## La leçon

Les features disent **où dépenser l'énergie**. Contre un détecteur **par-flux** qui juge la **taille** des flux,
jouer sur le **temps** (temporisation) ne sert à rien ; changer la **forme** du flux (camouflage par la taille)
évade. C'est l'inverse du cas de la [balise C2](../02_balise_c2/), où ce sont justement les débits (donc le
temps) que le modèle regarde.

## Régénérer les figures

`python3 gen.py` (sans dépendance). Importances d'un modèle force brute seule (benign + ftp/ssh-patator du
dataset `20261122-125324`) ; courbe de sensibilité lue depuis [`code/recherche/resultats_taille_ftp.csv`](../../code/recherche/resultats_taille_ftp.csv) ; diff pcap dans [`pcap_diff_flux`](pcap_diff_flux/).
