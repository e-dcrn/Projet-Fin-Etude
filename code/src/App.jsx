import { useEffect, useState } from 'react';
import Toolbar from './components/Toolbar.jsx';
import TopologyCanvas from './components/TopologyCanvas.jsx';
import SimulationPanel from './components/SimulationPanel.jsx';
import DetectionPanel from './components/DetectionPanel.jsx';
import DatasetDialog from './components/DatasetDialog.jsx';
import ModelDialog from './components/ModelDialog.jsx';
import ActivitySummary from './components/ActivitySummary.jsx';
import { useLab } from './hooks/useLab.js';
import { useTraffic } from './hooks/useTraffic.js';
import { useDatasets } from './hooks/useDatasets.js';
import { useModels } from './hooks/useModels.js';
import { useDetection } from './hooks/useDetection.js';
import { TOPOLOGIES } from './utils/topology.js';

const TABS = [
  { id: 'simulation', label: 'Simulation' },
  { id: 'detection', label: 'Détection' },
];

/**
 * Racine de l'application : relie l'état (hooks) aux composants d'affichage.
 *
 * Réseau arrêté : le schéma occupe tout l'écran pour choisir la topologie.
 * Réseau démarré : le schéma passe en vignette dans la colonne de gauche et la
 * zone principale affiche la simulation ou la détection (onglets).
 */
export default function App() {
  const lab = useLab();
  const running = lab.status === 'running';
  const online = lab.status !== 'offline';

  // Topologie affichée : celle qui tourne, sinon celle choisie dans la liste.
  const [chosenId, setChosenId] = useState(TOPOLOGIES[0].id);
  const topology = TOPOLOGIES.find((t) => t.id === (lab.topology ?? chosenId)) ?? TOPOLOGIES[0];

  const traffic = useTraffic(running);
  const datasets = useDatasets(online);
  const models = useModels(online);
  const detection = useDetection(running);

  const [tab, setTab] = useState('simulation');
  const [mapExpanded, setMapExpanded] = useState(false);
  const [datasetsOpen, setDatasetsOpen] = useState(false);
  const [modelsOpen, setModelsOpen] = useState(false);

  const live = { simulation: traffic.active, detection: detection.running };

  // Échap referme le schéma agrandi.
  useEffect(() => {
    if (!mapExpanded) return undefined;
    const onKey = (e) => { if (e.key === 'Escape') setMapExpanded(false); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [mapExpanded]);

  return (
    <div className="app">
      <Toolbar
        lab={lab}
        topologyId={topology.id}
        onChooseTopology={setChosenId}
        active={{
          dataset: datasets.run?.phase === 'running',
          training: models.run?.phase === 'running',
        }}
        onOpenDatasets={() => setDatasetsOpen(true)}
        onOpenModels={() => setModelsOpen(true)}
      />

      {lab.error && <div className="lab-error" role="alert">{lab.error}</div>}

      {running ? (
        <main className="workspace workspace--running">
          <aside className="sidebar">
            <div className={`minimap${mapExpanded ? ' minimap--expanded' : ''}`}>
              <div className="minimap__head">
                <span className="minimap__title">{topology.name}</span>
                <button type="button" className="btn btn--ghost btn--xs" onClick={() => setMapExpanded((v) => !v)}>
                  {mapExpanded ? 'Réduire' : 'Agrandir'}
                </button>
              </div>
              <TopologyCanvas topology={topology} onlineIds={lab.onlineIds} compact={!mapExpanded} />
            </div>
            {mapExpanded && <div className="minimap-backdrop" onClick={() => setMapExpanded(false)} />}
            <ActivitySummary traffic={traffic} detection={detection} topology={topology} />
          </aside>

          <section className="stage">
            <nav className="tabs" role="tablist">
              {TABS.map((t) => (
                <button key={t.id} type="button" role="tab" aria-selected={tab === t.id}
                  className={`tabs__tab${tab === t.id ? ' tabs__tab--active' : ''}`} onClick={() => setTab(t.id)}>
                  {t.label}
                  {live[t.id] && <span className="live-dot" title="En cours" />}
                </button>
              ))}
            </nav>
            {/* Les deux onglets restent montés (l'inactif est masqué) : leurs
                sélections survivent au changement d'onglet. */}
            <div className="stage__body" hidden={tab !== 'simulation'}>
              <SimulationPanel traffic={traffic} topology={topology} />
            </div>
            <div className="stage__body" hidden={tab !== 'detection'}>
              <DetectionPanel detection={detection} models={models.models} topology={topology} />
            </div>
          </section>
        </main>
      ) : (
        <main className="workspace">
          <div className="workspace__center">
            <TopologyCanvas topology={topology} onlineIds={lab.onlineIds} />
            <p className="workspace__description">{topology.description}</p>
          </div>
        </main>
      )}

      <DatasetDialog
        open={datasetsOpen}
        datasets={datasets}
        traffic={traffic}
        topology={topology}
        labRunning={running}
        onClose={() => setDatasetsOpen(false)}
      />
      <ModelDialog open={modelsOpen} models={models} datasets={datasets.datasets} onClose={() => setModelsOpen(false)} />
    </div>
  );
}
