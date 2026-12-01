# Attaque 2 — balise C2 HTTP (évasion par le timing)

**L'attaque.** Une **balise C2** (beaconing) : un implant maintient une connexion HTTP persistante (keep-alive)
vers le serveur et répète une petite requête `GET /api/status` à intervalle régulier — le canal discret par
lequel un attaquant « appelle la maison ». C'est **un seul flux** qui dure, dont les paquets reviennent au même
rythme. Code : `http-beacon` dans `backend/app/traffic.py`.

**Détectée telle quelle** (expérience 3 du [rapport](../../code/docs/rapports/rapport_evasion.md)) : la balise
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

## Régénérer les figures

`python3 gen.py` (sans dépendance). Importances issues du modèle `20261201-212817` (balise).
