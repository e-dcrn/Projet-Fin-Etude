import TopologyMenu from './TopologyMenu.jsx';
import { PlayIcon, StopIcon } from './icons/ActionIcons.jsx';

const LAB_STATUS = {
  unknown: { label: '…', className: '' },
  offline: { label: 'Backend hors ligne', className: 'lab-status--offline' },
  stopped: { label: 'Arrêté', className: 'lab-status--stopped' },
  running: { label: 'En marche', className: 'lab-status--running' },
};

/**
 * Barre d'outils : choix de la topologie, démarrage / arrêt du réseau, et
 * ouverture des boîtes de dialogue (datasets, modèles).
 *
 * `active` : tâches de fond en cours { dataset, training }.
 */
export default function Toolbar({ lab, topologyId, onChooseTopology, active, onOpenDatasets, onOpenModels }) {
  const status = LAB_STATUS[lab.status];
  const running = lab.status === 'running';
  const online = lab.status !== 'offline';

  return (
    <header className="toolbar">
      <div className="toolbar__group">
        <strong className="toolbar__brand">IDS Lab</strong>
        <TopologyMenu topologyId={topologyId} onChoose={onChooseTopology} disabled={running || lab.busy} />
        {running ? (
          <button type="button" className="btn" onClick={lab.stop} disabled={lab.busy}><StopIcon />Arrêter</button>
        ) : (
          <button type="button" className="btn btn--primary" onClick={() => lab.start(topologyId)} disabled={!online || lab.busy}>
            <PlayIcon />Démarrer
          </button>
        )}
        <span className={`lab-status ${status.className}`}>
          <span className="status-dot" />
          {lab.busy ? (running ? 'Arrêt…' : 'Démarrage…') : status.label}
        </span>
      </div>

      {online && (
        <div className="toolbar__group">
          <button type="button" className="btn btn--ghost" onClick={onOpenDatasets}>
            Datasets{active.dataset && <span className="live-dot" title="Génération en cours" />}
          </button>
          <button type="button" className="btn btn--ghost" onClick={onOpenModels}>
            Modèles{active.training && <span className="live-dot" title="Entraînement en cours" />}
          </button>
        </div>
      )}
    </header>
  );
}
