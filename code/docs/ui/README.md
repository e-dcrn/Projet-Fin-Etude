# Refonte de l'interface : avant / après

Captures à 1440 × 900, topologie « Petit LAN », avec le même état côté moteur pour les deux versions :
détection active (modèle `force-brute-rf`), trafic bénin et une force brute FTP de PC-1 vers le Serveur.

Changements principaux :

- plus d'emojis ni de textes d'explication dans les boutons, titres et panneaux ;
- une fois le réseau démarré, le schéma passe en vignette à gauche (bouton **Agrandir**) avec un résumé de
  l'activité, et Simulation / Détection deviennent deux onglets qui occupent la zone principale ;
- les choix d'un onglet sont conservés quand on passe à l'autre, et l'attaque part par défaut de PC-1 vers
  le Serveur ;
- style plus sobre : barre d'outils claire, une seule couleur d'accent, plus de bouton jaune « actif ».

Aucune modification du backend.

## Réseau arrêté

| Avant | Après |
| --- | --- |
| ![](avant_reseau_arrete.png) | ![](apres_reseau_arrete.png) |

## Réseau démarré : simulation

Avant, le schéma gardait tout l'écran et les panneaux s'ouvraient dans une colonne étroite à droite.

| Avant (schéma seul) | Avant (panneau Simulation) | Après |
| --- | --- | --- |
| ![](avant_reseau_lance.png) | ![](avant_simulation.png) | ![](apres_simulation.png) |

## Détection

| Avant | Après |
| --- | --- |
| ![](avant_detection.png) | ![](apres_detection.png) |

## Explication d'un verdict

| Avant | Après |
| --- | --- |
| ![](avant_explication_verdict.png) | ![](apres_explication_verdict.png) |
