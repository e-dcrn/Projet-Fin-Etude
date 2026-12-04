import { useState } from 'react';
import JobProgress from './JobProgress.jsx';
import { BENIGN_KINDS } from './SimulationPanel.jsx';
import { toggled, useAction } from '../hooks/useAction.js';
import { formatDate, formatDuration } from '../utils/format.js';
import { attackTargets, benignTargets, devicesOf, ipOf } from '../utils/topology.js';
import { TrashIcon, DownloadIcon } from './icons/ActionIcons.jsx';

// Durées du programme (secondes) : leurs bornes ne sont imposées qu'ici (le serveur fait confiance).
const DURATIONS = [
  { id: 'warmup', label: 'Bénin seul au début', min: 0, max: 600 },
  { id: 'gap', label: 'Bénin entre deux attaques', min: 0, max: 600 },
  { id: 'cooldown', label: 'Bénin seul à la fin', min: 0, max: 600 },
  { id: 'maxAttack', label: 'Durée max. d\'une attaque', min: 5, max: 600 },
];

let rowKey = 0;
const newRow = (fields) => ({ key: ++rowKey, attack: '', source: '', target: '', speed: 'fast', repeat: 2, ...fields });


/** Décompte des flux par étiquette (pastilles rouges pour les attaques). */
export function FlowCounts({ counts }) {
  return (
    <div className="flow-counts">
      {Object.entries(counts ?? {}).map(([label, n]) => (
        <span key={label} className={`flow-chip${label === 'BENIGN' ? '' : ' flow-chip--attack'}`}>
          {label} : {n}
        </span>
      ))}
    </div>
  );
}

/** Rôle d'un dataset dans un groupe : programme de base (avec N variantes) ou variante (et ce qui a changé). */
export function GroupInfo({ dataset }) {
  const group = dataset.group;
  if (!group) return null;
  if (group.role === 'base') {
    return <span className="dataset__group">Base · {group.variants} variante(s) de test générée(s)</span>;
  }
  return (
    <span className="dataset__group dataset__group--variant" title={group.changes?.join('\n')}>
      Variante {group.index} de test · {group.changes?.join(' ; ')}
    </span>
  );
}

function DownloadLinks({ id, fileUrl }) {
  return (
    <span className="dataset__files">
      <a className="btn btn--light btn--xs" href={fileUrl(id, 'flows.csv')} download><DownloadIcon />CSV</a>
      <a className="btn btn--light btn--xs" href={fileUrl(id, 'capture.pcap')} download><DownloadIcon />pcap</a>
      <a className="btn btn--light btn--xs" href={fileUrl(id, 'meta.json')} download><DownloadIcon />meta.json</a>
    </span>
  );
}

/**
 * Boîte de dialogue des datasets étiquetés (voir useDatasets et backend/app/datasets.py) :
 *   list → datasets sauvegardés (téléchargement, suppression)
 *   form → programme d'un nouveau dataset : sonde, trafic bénin, attaques, durées
 *   et, pendant / après une génération, sa progression.
 */
export default function DatasetDialog({ open, datasets, traffic, topology, labRunning, onClose }) {
  const [view, setView] = useState('list');
  if (!open) return null;

  const { run } = datasets;
  return (
    <div className="modal-backdrop">
      <div className="modal modal--wide" role="dialog" aria-modal="true" aria-labelledby="dataset-title">
        {run ? (
          <RunContent
            run={run}
            datasets={datasets}
            onClose={onClose}
            onDone={() => { datasets.dismissRun(); setView('list'); }}
          />
        ) : view === 'form' ? (
          <FormContent datasets={datasets} traffic={traffic} topology={topology} onBack={() => setView('list')} />
        ) : (
          <ListContent datasets={datasets} labRunning={labRunning} onNew={() => setView('form')} onClose={onClose} />
        )}
      </div>
    </div>
  );
}

function ListContent({ datasets, labRunning, onNew, onClose }) {
  const { error, act } = useAction();
  const remove = (ds) => window.confirm(`Supprimer le dataset « ${ds.name} » ?`) && act(() => datasets.remove(ds.id));

  return (
    <>
      <h2 id="dataset-title" className="modal__title">Datasets</h2>
      {(error || datasets.error) && <div className="traffic-error" role="alert">{error || datasets.error}</div>}

      {datasets.datasets.length === 0 ? (
        <p className="panel-hint">Aucun dataset pour le moment.</p>
      ) : (
        <ul className="dataset-list">
          {datasets.datasets.map((ds) => (
            <li key={ds.id} className="dataset">
              <div className="dataset__line">
                <strong className="dataset__name">{ds.name}</strong>
                <span className="dataset__meta">
                  {formatDate(ds.createdAt)} · {formatDuration(ds.durationSec)} · {ds.total} flux · sonde {ds.probe?.name}
                </span>
              </div>
              <GroupInfo dataset={ds} />
              <FlowCounts counts={ds.counts} />
              <div className="dataset__actions">
                <DownloadLinks id={ds.id} fileUrl={datasets.fileUrl} />
                <button type="button" className="btn btn--light btn--xs dataset__delete" onClick={() => remove(ds)}>
                  <TrashIcon />Supprimer
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}

      <div className="modal__actions">
        {!labRunning && <span className="modal__hint">Réseau arrêté.</span>}
        <button type="button" className="btn btn--light" onClick={onClose}>Fermer</button>
        <button type="button" className="btn btn--primary" onClick={onNew} disabled={!labRunning}>
          Nouveau dataset
        </button>
      </div>
    </>
  );
}

function FormContent({ datasets, traffic, topology, onBack }) {
  const sources = devicesOf(topology, 'pc', 'server');
  // Point de capture : la Sonde IDS (tout le segment, comme la détection en direct).
  const probe = devicesOf(topology, 'ids')[0];
  const ipTargets = attackTargets(topology, 'ip');
  const subnetTargets = attackTargets(topology, 'subnet');

  // Valeurs par défaut : les PC comme émetteurs de trafic bénin, et un premier
  // scan du premier serveur depuis un PC.
  const serverIp = ipOf(topology, devicesOf(topology, 'server')[0].id);
  const defaultTarget = () => serverIp;
  const [name, setName] = useState('');
  const [emittersOff, setEmittersOff] = useState(() => new Set(sources.filter((s) => s.type !== 'pc').map((s) => s.id)));
  const [kindsOff, setKindsOff] = useState(() => new Set()); // types décochés (un type disponible est coché d'office)
  const [profile, setProfile] = useState('moderate');
  const [rows, setRows] = useState(() => {
    const pc = sources.find((s) => s.type === 'pc');
    return [newRow({ attack: 'tcp-connect-scan', source: pc?.id ?? '', target: defaultTarget() })];
  });
  const [durations, setDurations] = useState({ warmup: 30, gap: 10, cooldown: 20, maxAttack: 60 });
  const [variants, setVariants] = useState(2);
  const { busy, error, act } = useAction();

  const attackOf = (id) => traffic.attacks.find((a) => a.id === id);
  const updateRow = (key, fields) => setRows((prev) => prev.map((r) => (r.key === key ? { ...r, ...fields } : r)));
  const toggleEmitter = (id) => setEmittersOff((prev) => toggled(prev, id));

  const emitters = sources.filter((s) => !emittersOff.has(s.id));
  const kindsArr = BENIGN_KINDS.map((k) => k.id).filter((id) => !kindsOff.has(id));
  const toggleKind = (id) => setKindsOff((prev) => toggled(prev, id));
  const runCount = rows.reduce((n, r) => n + Number(r.repeat || 0), 0);
  // Pire cas : chaque attaque va jusqu'à sa durée maximale (+ ~30 s d'extraction des flux).
  const maxSeconds = (durations.warmup + runCount * durations.maxAttack + Math.max(runCount - 1, 0) * durations.gap
    + durations.cooldown + 30) * (1 + variants);
  const rowsValid = rows.length > 0 && rows.every((r) => r.attack && r.source && r.target && r.repeat >= 1);
  const canStart = rowsValid && (emitters.length === 0 || kindsArr.length > 0) && !busy;

  const submit = () => {
    return act(() => datasets.generate({
        name,
        probe: probe.id,
        kinds: kindsArr,
        profile,
        benign: emitters.map((em) => ({ node: em.id, targets: benignTargets(topology, em.id) })),
        attacks: rows.map(({ attack, source, target, speed, repeat }) => ({ attack, source, target, speed, repeat: Number(repeat) })),
        ...durations,
        variants,
      }));
  };

  return (
    <>
      <h2 id="dataset-title" className="modal__title">Nouveau dataset</h2>
      {error && <div className="traffic-error" role="alert">{error}</div>}

      <div className="dataset-form">
        <div className="dataset-form__grid">
          <label className="field field--compact">
            <span className="field__label">Nom</span>
            <input className="field__input" value={name} placeholder="ex. Scans + force brute, petit LAN"
              onChange={(e) => setName(e.target.value)} maxLength={80} />
          </label>
          <div className="field field--compact">
            <span className="field__label">Point de capture</span>
            <span className="field__input field__input--static">{probe.name}</span>
          </div>
        </div>

        <h3 className="traffic-section__title">Trafic bénin</h3>
        <div className="dataset-form__grid">
          <div className="traffic-field">
            <span className="field__label">Émetteurs</span>
            <div className="check-row">
              {sources.map((s) => (
                <label key={s.id} className="check">
                  <input type="checkbox" checked={!emittersOff.has(s.id)} onChange={() => toggleEmitter(s.id)} />
                  <span>{s.name}</span>
                </label>
              ))}
            </div>
          </div>
          <label className="field field--compact">
            <span className="field__label">Fréquence (par émetteur)</span>
            <select className="field__input" value={profile} onChange={(e) => setProfile(e.target.value)}>
              {traffic.profiles.map((p) => (
                <option key={p.id} value={p.id}>{p.label}</option>
              ))}
            </select>
          </label>
        </div>
        <div className="traffic-field">
          <span className="field__label">Types de trafic</span>
          <div className="check-row">
            {BENIGN_KINDS.map((k) => (
              <label key={k.id} className="check">
                <input type="checkbox" checked={!kindsOff.has(k.id)} onChange={() => toggleKind(k.id)} />
                <span>{k.label}</span>
              </label>
            ))}
          </div>
        </div>

        <h3 className="traffic-section__title">Attaques</h3>
        <table className="attack-table">
          <thead>
            <tr>
              <th>Attaque</th><th>Depuis</th><th>Cible</th><th>Vitesse</th><th>Fois</th><th aria-label="Retirer" />
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => {
              const attack = attackOf(r.attack);
              const targets = attack?.needs === 'subnet' ? subnetTargets : ipTargets;
              return (
                <tr key={r.key}>
                  <td>
                    <select className="field__input" value={r.attack} aria-label="Attaque"
                      onChange={(e) => {
                        const next = attackOf(e.target.value);
                        updateRow(r.key, { attack: e.target.value, target: next?.needs === 'subnet' ? (subnetTargets[0]?.value ?? '') : defaultTarget() });
                      }}>
                      <option value="" disabled>Choisir…</option>
                      {traffic.attacks.map((a) => (
                        <option key={a.id} value={a.id}>{a.name}</option>
                      ))}
                    </select>
                  </td>
                  <td>
                    <select className="field__input" value={r.source} aria-label="Source" onChange={(e) => updateRow(r.key, { source: e.target.value })}>
                      <option value="" disabled>Choisir…</option>
                      {sources.map((s) => (
                        <option key={s.id} value={s.id}>{s.name}</option>
                      ))}
                    </select>
                  </td>
                  <td>
                    <select className="field__input" value={r.target} aria-label="Cible" onChange={(e) => updateRow(r.key, { target: e.target.value })}>
                      <option value="" disabled>Choisir…</option>
                      {targets.map((t) => (
                        <option key={t.value} value={t.value}>{t.label}</option>
                      ))}
                    </select>
                  </td>
                  <td>
                    <select className="field__input" value={r.speed} aria-label="Vitesse"
                      onChange={(e) => updateRow(r.key, { speed: e.target.value })}>
                      {traffic.speeds.map((s) => (
                        <option key={s.id} value={s.id}>{s.label}</option>
                      ))}
                    </select>
                  </td>
                  <td>
                    <input className="field__input attack-table__repeat" type="number" min={1} max={10} value={r.repeat}
                      aria-label="Répétitions" onChange={(e) => updateRow(r.key, { repeat: e.target.value })} />
                  </td>
                  <td>
                    <button type="button" className="icon-btn" title="Retirer"
                      onClick={() => setRows((prev) => prev.filter((x) => x.key !== r.key))}>×</button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        <button type="button" className="btn btn--light btn--xs"
          onClick={() => setRows((prev) => [...prev, newRow({ source: prev[prev.length - 1]?.source ?? '', target: defaultTarget() })])}>
          Ajouter une attaque
        </button>

        <h3 className="traffic-section__title">Durées (secondes)</h3>
        <div className="dataset-form__durations">
          {DURATIONS.map((d) => (
            <label key={d.id} className="field field--compact">
              <span className="field__label">{d.label}</span>
              <input className="field__input" type="number" min={d.min} max={d.max} value={durations[d.id]}
                onChange={(e) => setDurations((prev) => ({ ...prev, [d.id]: Math.min(d.max, Math.max(d.min, Number(e.target.value) || 0)) }))} />
            </label>
          ))}
        </div>
        <h3 className="traffic-section__title">Datasets de test</h3>
        <label className="field field--compact field--inline-row">
          <span className="field__label">Variantes de test</span>
          <input className="field__input" type="number" min={0} max={5} value={variants}
            onChange={(e) => setVariants(Math.min(5, Math.max(0, Number(e.target.value) || 0)))} />
        </label>
        <p className="field__hint">
          Mêmes attaques et cibles, avec d'autres sources, vitesses et intensités de trafic bénin.
        </p>

        <p className="field__hint">
          {runCount} attaque(s){variants > 0 ? ` · ${1 + variants} datasets` : ''} · durée max. ≈ {formatDuration(maxSeconds)}.
          Le trafic bénin en cours sera remplacé.
        </p>
      </div>

      <div className="modal__actions">
        <button type="button" className="btn btn--light" onClick={onBack} disabled={busy}>Retour</button>
        <button type="button" className="btn btn--primary" onClick={submit} disabled={!canStart}>
          Générer
        </button>
      </div>
    </>
  );
}

function RunContent({ run, datasets, onClose, onDone }) {
  const produced = run.done?.datasets ?? [];
  return (
    <JobProgress
      run={run}
      titleId="dataset-title"
      titles={{ running: 'Génération du dataset…', done: produced.length > 1 ? 'Datasets prêts' : 'Dataset prêt', failed: 'Échec de la génération', cancelled: 'Génération annulée' }}
      doneCaption={produced.length > 1 ? `${produced.length} datasets générés` : `${produced[0]?.total ?? 0} flux étiquetés`}
      onCancel={datasets.cancel}
      onHide={onClose}
      onDone={onDone}
      doneLabel="Voir les datasets"
    >
      {produced.map((ds) => (
        <div key={ds.id} className="dataset dataset--result">
          <div className="dataset__line">
            <strong className="dataset__name">{ds.name}</strong>
            <span className="dataset__meta">
              {formatDuration(ds.durationSec)} · sonde {ds.probe?.name}
            </span>
          </div>
          <GroupInfo dataset={ds} />
          <FlowCounts counts={ds.counts} />
          <div className="dataset__actions">
            <DownloadLinks id={ds.id} fileUrl={datasets.fileUrl} />
          </div>
        </div>
      ))}
    </JobProgress>
  );
}
