/**
 * Icônes d'action (boutons) — style trait, comme les icônes d'équipements.
 * Elles utilisent `currentColor` et se dimensionnent sur la taille du texte
 * (width/height = 1em) : la couleur et la taille suivent donc le bouton parent.
 *
 * Posées seulement là où elles aident à lire l'action (démarrer, arrêter,
 * lancer, supprimer, télécharger, nettoyer), pas partout.
 */

const svgProps = {
  viewBox: '0 0 24 24',
  width: '1em',
  height: '1em',
  fill: 'none',
  stroke: 'currentColor',
  strokeWidth: 2,
  strokeLinecap: 'round',
  strokeLinejoin: 'round',
  'aria-hidden': true,
};

/** Démarrer : triangle « lecture » (contour, comme les autres icônes). */
export function PlayIcon() {
  return (
    <svg {...svgProps}>
      <path d="M8 5.5 18.5 12 8 18.5z" />
    </svg>
  );
}

/** Arrêter : carré « stop » (contour). */
export function StopIcon() {
  return (
    <svg {...svgProps}>
      <rect x="6" y="6" width="12" height="12" rx="2.5" />
    </svg>
  );
}

/** Lancer une attaque : réticule de visée (contour épuré). */
export function TargetIcon() {
  return (
    <svg {...svgProps}>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M12 1.5v4M12 18.5v4M1.5 12h4M18.5 12h4" />
      <circle cx="12" cy="12" r="1.4" fill="currentColor" stroke="none" />
    </svg>
  );
}

/** Supprimer : corbeille. */
export function TrashIcon() {
  return (
    <svg {...svgProps}>
      <path d="M4 7h16M10 11v6M14 11v6M5 7l1 13h12l1-13M9 7V4h6v3" />
    </svg>
  );
}

/** Télécharger : flèche vers un plateau. */
export function DownloadIcon() {
  return (
    <svg {...svgProps}>
      <path d="M12 3v12M7 10l5 5 5-5M5 21h14" />
    </svg>
  );
}

/** Remettre à zéro : flèche circulaire. */
export function ResetIcon() {
  return (
    <svg {...svgProps}>
      <path d="M3 12a9 9 0 1 0 3-6.7L3 8" />
      <path d="M3 3v5h5" />
    </svg>
  );
}

/** Effacer / nettoyer : gomme. */
export function EraseIcon() {
  return (
    <svg {...svgProps}>
      <path d="M8 20H5l-2-2a2 2 0 0 1 0-3L13 4a2 2 0 0 1 3 0l5 5a2 2 0 0 1 0 3l-8 8z" />
      <path d="M8 20l-4-4M20 20H10" />
    </svg>
  );
}
