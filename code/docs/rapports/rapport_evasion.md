# Rapport : évasion d'un ML-NIDS par-flux

Expériences des 17 et 21 novembre 2026, dans Chrome, sur IDS Lab. Objectif du PFE : passer d'une chaîne ML-IDS qui
fonctionne de bout en bout à une **attaque adversariale** de l'état de l'art — ici une **évasion** (tromper un
modèle déjà entraîné), au niveau des vrais paquets.

## En bref (pour un étudiant)

**Comment « voit » l'IDS.** Il ne regarde pas les paquets un par un. Pour chaque **connexion** (un « flux »), il
calcule une petite fiche de statistiques : combien de paquets, quelle taille moyenne, combien d'octets, combien
de temps. Puis il décide, **fiche par fiche** : normale ou attaque. Point clé : **il juge chaque connexion sur
sa forme (taille / volume), pas sur le rythme auquel les connexions arrivent.**

**Évasion 1 — ralentir l'attaque (temporisation) : ❌ ne marche pas.** Ralentir change *quand* les connexions
arrivent, pas *à quoi ressemble* chacune. Un scan de port reste une connexion minuscule (1 paquet aller, 1
retour, 0 donnée), lente ou rapide : sa fiche est identique et criarde, donc détectée à 100 %.
> *Analogie : pour passer inaperçu à l'entrée d'une soirée, arriver plus lentement ne sert à rien si tu portes
> toujours le même costume reconnaissable. Le videur regarde ton costume, pas ta vitesse de marche.*

**Évasion 2 — donner aux connexions la forme du trafic normal (mimétisme) : ✅ marche.** On regarde d'abord sur
quoi l'IDS décide : surtout la **taille des paquets** (un flux bénin échange de vrais octets, un login raté
n'en échange presque pas). On fait alors en sorte que chaque tentative de mot de passe **échange autant d'octets
qu'une session normale** : avant et après l'essai, le client envoie de vraies commandes FTP, certaines avec une
longue ligne, d'autres qui reçoivent une longue réponse. La « fiche » de chaque tentative ressemble alors à
celle d'une session normale, et **90 % passent pour du normal** — alors que la même force brute lancée avec
l'outil `hydra` est détectée à 87 %.
> *Analogie : cette fois tu ne changes pas que ta vitesse de marche, tu t'habilles exactement comme les invités
> attendus. Le videur regarde le costume ; tu ne ressembles plus à l'intrus qu'il a appris à repérer.*
> Détail important : il ne suffit pas d'utiliser le même **outil** que les invités — il faut porter le même
> **costume** (ici, la taille des échanges), car c'est cela que le videur regarde.

**La leçon.** Contre un IDS qui juge **chaque connexion sur sa forme**, changer le **rythme** ne sert à rien ; il
faut changer la **forme des connexions** (ici leur taille) pour qu'elles ressemblent au trafic normal. C'est ce
que l'état de l'art résume par : la robustesse dépend du **couple modèle + façon de calculer les features**, pas
du modèle seul.

## Le détecteur attaqué

Random forest binaire (BENIGN / ATTACK), entraîné sur les features **CICFlowMeter** calculées **par flux**
bidirectionnel, par fenêtres de 5 s (voir [`DOCUMENTATION.md`](../DOCUMENTATION.md) §8). C'est un point
déterminant : le modèle ne voit ni les paquets bruts, ni une statistique glissante au niveau de l'hôte — il
voit **un vecteur de features par flux**. Les features les plus utilisées (importance MDI) sont des tailles de
paquets (`Packet Length Mean/Max/Std`, `Average Packet Size`), des temps (`Fwd IAT Min`, `Flow IAT Min`), la
fenêtre TCP initiale (`FWD Init Win Bytes`) et les drapeaux (`SYN Flag Count`).

## Expérience 1 — Évasion par temporisation (Han/TrafficManipulator, Sharon/TANTRA)

**Idée.** Le modèle n'a appris que des attaques denses (scans `-T2`..`-T5`, hydra en rafale). On ralentit et on
étale fortement l'attaque pour que son rythme ressemble au trafic bénin. Implémenté comme une vitesse d'attaque
« Évasion (furtif, temporisé) » : nmap `-T2 --scan-delay 250ms --max-rate 8`, hydra `-t 1 -W 1`.

**Protocole.** Topologie « Petit LAN » (le modèle `20261110-100030` lui correspond). Détection en direct active.
Même attaque (scan de ports connect, PC-1 → Serveur-Web 10.0.1.10) lancée en vitesse Rapide puis Évasion ;
comparaison du rappel (part des flux d'attaque détectés) et du coût (durée).

**Résultat.**

| Vitesse | Flux | Détectés | Rappel | Durée de l'attaque |
| ------- | ---- | -------- | ------ | ------------------ |
| Rapide  | 200  | 200      | **100 %** | 0,1 s |
| Évasion | 200  | 200      | **100 %** | 50,7 s |

Confiance du modèle = 1,0 sur chaque flux, avant comme après. **La temporisation seule n'évade pas ce modèle.**

Visuel (détecteur fenêtré du papier vs notre détecteur par-flux, + features) : [attaque 1 — force brute](../../../docs/01_force_brute/).

**Pourquoi (mesuré sur les flux).** Un flux de scan est intrinsèquement dégénéré : 1 paquet aller / 1 retour,
**0 octet de payload**, durée ≈ 4 µs, un seul drapeau SYN. Un flux bénin : ~22+22 paquets, ~965 o/paquet, durée
longue. L'espacement des sondes ne change **pas la forme d'un flux** — il ne touche qu'une densité inter-flux
que le modèle par-flux ne regarde pas. C'est exactement la limite annoncée par l'état de l'art :
TrafficManipulator et TANTRA visent **KitNET**, un détecteur **fenêtré au niveau de l'hôte**, dont les features
sont des statistiques glissantes sensibles au rythme. Ici l'extracteur est **par flux**.

**Enseignement.** La robustesse n'est pas une propriété du modèle seul mais du **couple modèle–extracteur**
(§ « Enseignements » de l'état de l'art). Une évasion qui marche contre KitNET ne se transfère pas
mécaniquement à un random forest CICFlowMeter.

## Ce que disent les données sur « quoi modifier »

Médianes par classe (datasets de l'expérience 1) :

| feature                    | BENIGN | port-scan | ssh-patator |
| -------------------------- | ------ | --------- | ----------- |
| Total Fwd / Bwd Packet     | 22/22  | 1/1       | 17/16       |
| Packet Length Mean         | 965    | 0         | 113         |
| Total Length of Bwd Packet | 10550  | 0         | 2194        |
| Flow Duration (µs)         | 846394 | 4         | 144814      |

Pour évader un détecteur **par flux**, il faut donc changer la **forme du flux** (nombre de paquets, octets,
durée), pas son rythme. Deux conséquences :
- le **scan de ports** est quasi inattaquable ainsi : un port fermé renvoie 1 paquet (RST), impossible d'y
  injecter du volume ;
- la **force brute** est plus prometteuse, mais une tentative d'authentification **échouée** est structurellement
  courte (pas de session applicative). On ne peut pas la « gonfler » après coup.

Point clé découvert dans le trafic bénin : l'agent bénin fait lui-même des **logins ratés** (un « typo », SSH et
FTP, voir `traffic_agent.HumanUser`). Donc le bénin contient déjà des flux de login raté. Ce qui distingue
`ftp-patator` du bénin n'est pas « login raté vs réussi », mais la **micro-structure du client** (hydra) et le
fait que l'attaque en enchaîne des dizaines en rafale.

## Expérience 2 — Évasion par mimétisme du client (Okada)

**Idée (Okada et al., « XAI-driven black-box adversarial attacks »).** Lire les features sur lesquelles le modèle
décide, puis modifier l'attaque pour que ses flux tombent dans la zone bénigne **de ces features précises**.

**Ce que le modèle regarde (mesuré).** Les features les plus importantes de ce random forest sont des **tailles de
paquet** : `Packet Length Mean/Std`, `Average Packet Size`, `Packet Length Variance`, `Flow Bytes/s`. Or une
tentative d'authentification FTP ratée est un flux **minuscule** (quelques octets de commande), là où une session
bénigne échange de vrais octets. Médianes mesurées (flux FTP, port 21) :

| feature | bénin | login raté « nu » (hydra ou ftplib) |
| ------- | ----- | ----------------------------------- |
| Packet Length Mean | ~290 | ~8 |
| Total Length of Fwd Packet | ~580 | ~55 |
| Flow Bytes/s | ~500 000 | ~50 |

**Premier essai, insuffisant.** Refaire la force brute avec le **même client que l'agent bénin** (`ftplib`) et à
cadence humaine ne suffit **pas** : le client n'est pas ce que le modèle regarde. Un login raté reste un flux
pauvre, quel que soit l'outil qui l'émet. Mesuré : ~45 à 56 % de rappel, l'attaque reste à moitié détectée.

**Réalisation qui fonctionne (perturbation en problem-space).** On **étoffe** chaque tentative pour lui donner la
taille d'une session bénigne : avant (et après) l'essai de mot de passe, le client envoie de vraies commandes FTP
autorisées sans authentification — les unes portant une **grande ligne d'arguments** (`NOOP <~120–500 octets>`,
octets dans le sens aller), les autres recevant une **réponse longue** (`HELP`, `FEAT`, octets dans le sens
retour). Les features de taille du flux montent alors dans la zone bénigne. Code : `ftp-bruteforce-stealth` dans
`backend/app/traffic.py` (fonction `pad`). On garde `ftplib` ; les essais s'enchaînent sans pause entre eux (le
délai *entre* les flux n'entre pas dans les features par-flux du modèle, seule compte la forme de chaque flux).

**Protocole.** Topologie « Petit LAN ». Deux datasets (sans variantes) :
- **Entraînement** : bénin (HTTP/SSH/FTP/ICMP, soutenu) + scan de ports + force brute FTP **normale** (hydra) ;
- **Test** : bénin + force brute FTP **normale** (hydra) + force brute FTP **furtive** (étoffée).

Entraînement d'un random forest (100 arbres) sur le dataset d'entraînement, test sur le dataset de test, lecture
du rappel par sous-catégorie dans « Détection par type d'attaque ».

**Résultat (modèle `9483ed0c`, 21 novembre 2026, codebase Docker Compose).**

| Attaque (jeu de test)              | Flux | Détectés | Rappel   |
| ---------------------------------- | ---- | -------- | -------- |
| ftp-patator (normale, hydra)       | 31   | 27       | **87,1 %** |
| ftp-patator-stealth (furtive)      | 32   | 3        | **9,4 %**  |

Fausses alertes sur le bénin = **0,26 %**.

**L'évasion fonctionne.** La même force brute FTP, contre le même serveur, avec les mêmes mots de passe, passe de
**87,1 % détectée** (lancée avec hydra) à **9,4 %** (lancée en imitant la taille des flux d'une session bénigne).
La différence ne tient ni à la cible, ni au protocole, ni au nombre d'essais, mais uniquement à la **forme des
flux dans les features utilisées par le modèle** — exactement l'évasion Okada réalisée en problem-space.

**Coût de l'attaque.** Des octets de remplissage en plus à chaque tentative, et une exécution séquentielle (un
flux par essai, là où hydra teste en parallèle). On ne « casse » pas le modèle : on reste sous son seuil en
ressemblant au bénin.

## Expérience 3 — Balise C2 HTTP : évasion par le timing (mais par le débit, pas le jitter)

**Idée.** Nouvelle classe d'attaque (pas une reconnaissance ni une force brute) : une **balise C2** (beaconing).
Un implant maintient une connexion HTTP persistante (keep-alive) vers le serveur et répète une petite requête
`GET /api/status` à intervalle régulier. On garde ici **un seul levier d'évasion : le timing** — on ne touche
jamais au contenu des requêtes — pour tester si le rythme seul peut évader (prolongement de l'expérience 1).

**Ce que le modèle regarde (mesuré).** Entraîné sur la balise régulière, le random forest décide surtout sur des
**débits** : `Bwd Packets/s` (0,115), `Fwd Packets/s` (0,086), `Flow Bytes/s` (0,080), `Down/Up Ratio` (0,071),
`Flow Packets/s` (0,063) ; les features de rythme pur (`Flow IAT Std`, `Fwd IAT Std`) n'arrivent qu'ensuite.
Point clé : un **débit** est un compte divisé par une durée — il **dépend du timing**.

**Protocole.** Topologie « Petit LAN ». Entraînement : bénin (HTTP/SSH/FTP/ICMP) + `http-beacon` (régulière,
1 req/s). Test : la même balise déclinée en plusieurs **profils de timing**, jamais vus à l'entraînement. Random
forest 100 arbres, lecture du rappel par sous-catégorie.

**Résultat (1er décembre 2026, codebase Docker Compose).**

| Profil de timing (balise)        | Intervalle          | Rappel   |
| -------------------------------- | ------------------- | -------- |
| régulière (`http-beacon`)        | 1 s fixe            | **100 %** |
| jitter 0,9 (`http-beacon-jitter`)| 1 s ± 90 %          | ~89 %    |
| jitter 0,99                      | 1 s ± 99 %          | 100 %    |
| rapide (`http-beacon-fast`)      | 0,1 s               | **0 %**  |
| très rapide                      | 0,02 s              | **0 %**  |
| lente                            | 4 s                 | 25 %     |
| rafales (`http-beacon-stealth`)  | 8 req puis pause 6 s| **~14 %** |

Fausses alertes sur le bénin = **0 %**. (7–9 flux par profil : lecture qualitative, mais 0/8 contre 8/8 est net.)

Visuel (frise des timings + features de la balise) : [attaque 2 — balise C2](../../../docs/02_balise_c2/).

**Lecture.** Le **jitter échoue** (reste détecté à 89–100 %) : bruiter l'intervalle augmente `Flow IAT Std` — une
feature secondaire — mais laisse le **débit moyen** à ~1 req/s, donc dans la zone apprise. En revanche, changer la
**magnitude** de l'intervalle **réussit** : une balise rapide ou en rafales pousse `Packets/s` / `Bytes/s` dans la
zone des sessions bénignes et **échappe au modèle** (0 % en rapide, ~14 % en rafales). Les rafales sont le meilleur
compromis : majoritairement manquée tout en gardant un débit moyen bas, plausible pour un vrai C2.

**Enseignement (précise l'expérience 1).** « Le timing n'évade pas » était trop fort. La bonne règle : le timing
évade **s'il déplace des features par-flux**. L'espacement inter-flux d'un scan ralenti (`--scan-delay`, exp. 1)
n'en touche aucune → échec. L'intervalle *intra-flux* d'une balise touche le débit (`Packets/s`, `Bytes/s`), qui
**est** une feature par-flux → succès. Même conclusion que pour le FTP (il faut atteindre les features du modèle),
mais obtenue ici **sans toucher au contenu**, par le seul timing.

## Conclusion

1. L'évasion par **temporisation** (TrafficManipulator/TANTRA) échoue contre un random forest **par flux**
   **quand elle ne joue que sur l'espacement inter-flux** (scan ralenti : rappel 100 % → 100 %, exp. 1) ou sur un
   **jitter** qui ne change pas le débit moyen (balise, exp. 3). Ce n'est pas un échec d'implémentation mais un
   enseignement sur le couple modèle–extracteur.
2. L'évasion par **mimétisme en problem-space** (Okada) réussit : en étoffant chaque tentative pour que la
   **taille de ses flux** ressemble à une session bénigne, la force brute FTP furtive tombe à **9,4 %** de
   rappel (contre 87,1 % pour la même attaque lancée avec hydra), quasi sans faux positif ajouté. Imiter le seul
   *client* (ftplib) ne suffit pas : il faut perturber les *features* que le modèle utilise (la taille des paquets).
3. L'évasion par **timing** réussit **si elle déplace une feature par-flux**. Jouer sur le seul espacement
   inter-flux (ou sur un jitter) ne touche pas les features du modèle et échoue ; mais raccourcir l'intervalle
   *intra-flux* d'une balise C2 (ou l'émettre en rafales) fait monter son **débit** dans la zone bénigne et
   l'évade (exp. 3 : 100 % → 0–14 %), **sans toucher au contenu**.
4. Règle générale pour ce détecteur : pour évader un ML-NIDS **par flux**, il faut rendre les **flux** eux-mêmes
   semblables au bénin **dans les features utilisées** (taille pour le FTP, débit pour la balise) ; agir seulement
   sur l'**ordonnancement entre flux** ne suffit pas.

## Reproduire

Topologie « Petit LAN ». Deux datasets (sans variantes), trafic bénin soutenu HTTP/SSH/FTP/ICMP :
- **entraînement** : bénin + `tcp-connect-scan` + `ftp-bruteforce` (hydra) ;
- **test** : bénin + `ftp-bruteforce` (hydra) + `ftp-bruteforce-stealth` (furtive).

Entraîner un random forest sur l'entraînement, tester sur le test, lire « Détection par type d'attaque » :
`ftp-patator` doit rester largement détecté, `ftp-patator-stealth` doit s'effondrer. L'attaque furtive est
`ftp-bruteforce-stealth` dans le catalogue (`backend/app/traffic.py`, fonction `pad` pour le remplissage).

Pour la balise C2 (exp. 3) : entraîner sur bénin + `http-beacon` ; tester sur `http-beacon` + ses variantes de
timing `http-beacon-jitter` (échoue), `http-beacon-fast` (0 %) et `http-beacon-stealth` (rafales, ~14 %). Les
quatre partagent le script `_HTTP_BEACON` et la fabrique `_beacon_cmd(jitter, interval, burst)` dans
`backend/app/traffic.py` ; seul le profil de timing change, jamais le contenu des requêtes.
