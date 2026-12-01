# Frise : les attaques « timing-based » vues par le détecteur par-flux

Une seule image pour comprendre **pourquoi certaines évasions par le temps marchent et d'autres non**,
contre un détecteur qui classe **chaque flux sur une fenêtre de 5 s** (random forest + CICFlowMeter).
Accompagne l'[expérience 3 du rapport d'évasion](../../code/docs/rapports/rapport_evasion.md).

![Frise des attaques timing-based](frise_timing.svg)

## Comment la lire

- La bande bleue = la **fenêtre de détection de 5 s** : le modèle ne juge que les paquets qui tombent dedans.
- Chaque ligne est une attaque. **Seul le timing change d'une ligne à l'autre**, jamais le contenu des paquets.
- `|—|` = un **flux** (sa durée) ; chaque **rectangle** au-dessus = un **paquet**.

## Ce que montre chaque ligne

| Ligne | Timing | Dans la fenêtre | Verdict |
| ----- | ------ | --------------- | ------- |
| **Force brute (temporisée)** | plusieurs flux courts, espacés | des flux pauvres (2-3 paquets) | ❌ détectée |
| **Balise régulière** | 1 req/s fixe | 5 paquets réguliers | ❌ détectée · 100 % |
| **Balise + jitter** | 1 req/s bruité (±90 %) | 5 paquets irréguliers — **même nombre** | ❌ détectée · ~89 % |
| **Balise rapide** | intervalle 0,1 s | ~15 paquets (débit élevé) | ✅ évadée · 0 % |
| **Balise en rafales** | rafales serrées puis pause | 8 paquets groupés, débit moyen bas | ✅ évadée · ~14 % |

## La leçon

Le détecteur décide sur la **forme du flux dans la fenêtre** — surtout son **débit** (`Packets/s`, `Bytes/s`),
pas sa régularité.

- **Régulière vs jitter** : même nombre de paquets dans la fenêtre → **même débit** → toutes deux détectées.
  Bruiter l'intervalle (jitter) ne déplace qu'une feature secondaire (`Flow IAT Std`) : **ça ne suffit pas**.
- **Rapide / rafales** : le timing change le **nombre de paquets** dans la fenêtre → le débit rejoint celui
  d'une session bénigne → **évasion**.

Autrement dit : *le timing évade s'il modifie une feature par-flux (le débit), pas s'il ne joue que sur
l'espacement entre flux ou l'aléa des intervalles.* C'est la version « au temps » de la leçon FTP (il faut
atteindre les features que le modèle regarde), obtenue ici **sans toucher au contenu des paquets**.

## Reproduire / régénérer

Les mesures viennent du balayage de l'expérience 3 (catalogue `backend/app/traffic.py` : `http-beacon`,
`http-beacon-jitter`, `http-beacon-fast`, `http-beacon-stealth`). Le SVG est produit par
[`gen_frise.py`](gen_frise.py) (aucune dépendance) : `python3 gen_frise.py`.
