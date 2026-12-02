import { useState } from 'react';
import { useAction } from '../hooks/useAction.js';
import { formatPercent } from '../utils/format.js';
import { devicesOf, namesByIp } from '../utils/topology.js';
import { CLASSES, FeatureHistogram } from './ModelDialog.jsx';

// Issue d'un verdict comparé à la vérité terrain (voir backend/app/detection.py).
const OUTCOMES = {
  alert: { icon: '✔', label: 'Attaque détectée', className: 'det-event--detected' },
  false_alarm: { icon: '⚠', label: 'Fausse alerte', className: 'det-event--false' },
  missed: { icon: '✕', label: 'Manquée', className: 'det-event--missed' },
};

const PROTOCOLS = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' };

// Ce que l'explication d'un événement cherche à montrer, selon son issue.
const WHY = {
  alert: 'Détecté : le modèle a classé ce flux comme attaque. Cherchez les features où il tombe en zone malveillante.',
  false_alarm: 'Fausse alerte : ce flux bénin a été classé attaque. Cherchez les features où il tombe en zone malveillante.',
  missed: 'Évasion réussie : ce flux d\'attaque a été classé bénin. Cherchez les features où il tombe en zone bénigne.',
};

/** Pop-up « pourquoi ce verdict » : le flux placé sur les histogrammes bénin / malveillant du modèle. */
function EventExplanation({ event, title, model, onClose }) {
  const list = (model?.topFeatures ?? []).filter((f) => f.hist);
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal modal--wide" role="dialog" aria-modal="true" aria-labelledby="why-title"
           onClick={(e) => e.stopPropagation()}>
        <h2 id="why-title" className="modal__title">{OUTCOMES[event.outcome].icon} {title}</h2>
        <p className="modal__text">
          {clock(event.time)} · modèle : {event.predicted} ({formatPercent(event.confidence)})
          {event.truth !== 'BENIGN' ? ` · scénario : ${event.truth}` : ''}
        </p>
        {!event.features || list.length === 0 ? (
          <p className="field__hint">Pas d'explication : modèle à ré-entraîner, ou événement d'avant cette vue.</p>
        ) : (
          <>
            <p className="det-why__text">{WHY[event.outcome]}</p>
            <div className="feature-dists">
              {list.slice(0, 3).map((f) => <FeatureHistogram key={f.name} list={list} initial={f.name} flow={event.features} />)}
            </div>
            <p className="field__hint">
              {CLASSES.map(([, label, color]) => (
                <span key={label} style={{ color, fontWeight: 600, marginRight: 10 }}>━ {label}</span>
              ))}
              ┆ ce flux. Une feature à la fois : le modèle, lui, les combine.
            </p>
          </>
        )}
        <div className="modal__actions">
          <button type="button" className="btn" onClick={onClose}>Fermer</button>
        </div>
      </div>
    </div>
  );
}

const clock = (epoch) => (epoch ? new Date(epoch * 1000).toLocaleTimeString('fr-FR') : '');

/**
 * Panneau de détection en direct : la Sonde IDS de la topologie (reliée au switch
 * qu'elle surveille) analyse le trafic avec un modèle entraîné. Tout flux classé
 * ATTACK est affiché comme une attaque détectée ; les attaques lancées depuis
 * l'interface permettent en plus de signaler celles que le modèle a manquées.
 */
export default function DetectionPanel({ detection, models, topology, onClose }) {
  const probe = devicesOf(topology, 'ids')[0];
  const ipNames = namesByIp(topology);
  const [model, setModel] = useState('');
  const [opened, setOpened] = useState(null);  // événement dont l'explication est affichée (pop-up)
  const { busy, error, act: guard } = useAction();

  const chosenModel = model || models[0]?.id || '';
  const name = (ip) => ipNames.get(ip) ?? ip;
  const runningModel = models.find((m) => m.id === detection.model?.id);

  const { running, stats } = detection;
  const ago = detection.lastWindowAt ? Math.max(0, Math.round(Date.now() / 1000 - detection.lastWindowAt)) : null;

  return (
    <aside className="traffic-panel" aria-label="Détection en direct">
      <header className="traffic-panel__head">
        <strong>🛡 Détection en direct</strong>
        <button type="button" className="icon-btn" title="Fermer" onClick={onClose}>×</button>
      </header>

      {(error || detection.error) && <div className="traffic-error" role="alert">{error || detection.error}</div>}

      <section className="traffic-section traffic-section--first">
        <p className="panel-hint panel-hint--tight">
          La Sonde IDS reçoit une copie de tout le trafic du switch qu'elle surveille (port miroir). Le modèle classe
          chaque flux toutes les {detection.windowSec ?? 5} s.
        </p>

        {running ? (
          <>
            <p className="det-status">
              <span className="traffic-dot traffic-dot--on" />
              <span>
                <strong>{detection.ids?.name}</strong> analyse avec « {detection.model?.name} »
                <br />
                <span className="traffic-list__dest">
                  {ago === null ? 'première fenêtre en cours…' : `dernière analyse il y a ${ago} s`}
                </span>
              </span>
            </p>
            <button type="button" className="btn btn--block" onClick={() => guard(detection.stop)} disabled={busy}>
              ■ Arrêter la détection
            </button>
          </>
        ) : models.length === 0 ? (
          <p className="panel-hint">Aucun modèle : entraînez-en un d'abord (🧠 IDS).</p>
        ) : (
          <>
            <p className="field__hint">Sonde : <strong>{probe.name}</strong></p>
            <label className="field field--compact">
              <span className="field__label">Modèle</span>
              <select className="field__input" value={chosenModel} onChange={(e) => setModel(e.target.value)}>
                {models.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
              </select>
            </label>
            <button type="button" className="btn btn--primary btn--block" disabled={busy || !chosenModel}
              onClick={() => guard(() => detection.start(probe.id, chosenModel))}>
              ▶ Démarrer la détection
            </button>
          </>
        )}
      </section>

      {stats && (
        <section className="traffic-section">
          <div className="traffic-section__head">
            <h3 className="traffic-section__title">Bilan {running ? 'en direct' : 'de la dernière détection'}</h3>
            <button type="button" className="btn btn--light btn--xs" onClick={() => guard(detection.reset)} disabled={busy}
              title={running ? 'Remet le bilan à zéro ; la détection continue' : 'Efface le bilan de la dernière détection'}>
              Effacer
            </button>
          </div>
          <div className="det-kpis">
            <div className="det-kpi">
              <span className="det-kpi__value">{stats.alerts}</span>
              <span className="det-kpi__label">attaques détectées</span>
            </div>
            <div className="det-kpi">
              <span className="det-kpi__value det-kpi__value--warn">{stats.false_alarms ?? 0}</span>
              <span className="det-kpi__label">fausses alertes (bénin flagué attaque)</span>
            </div>
            <div className="det-kpi">
              <span className="det-kpi__value">{stats.missed}</span>
              <span className="det-kpi__label">flux d'attaque manqués</span>
            </div>
            <div className="det-kpi">
              <span className="det-kpi__value">{stats.flows}</span>
              <span className="det-kpi__label">flux analysés</span>
            </div>
          </div>
          {detection.byAttack?.length > 0 && (
            <ul className="det-attacks">
              {detection.byAttack.map((a) => (
                <li key={a.label}>
                  <strong>{a.label}</strong> : {a.detected}/{a.detected + a.missed} flux détectés
                </li>
              ))}
            </ul>
          )}
          <p className="field__hint">
            Le modèle ne voit que les paquets, jamais les étiquettes : il devine.
          </p>
        </section>
      )}

      {detection.events.length > 0 && (
        <section className="traffic-section">
          <h3 className="traffic-section__title">Derniers événements</h3>
          <ul className="det-events">
            {detection.events.map((ev, i) => {
              const outcome = OUTCOMES[ev.outcome];
              return (
                <li key={`${ev.time}-${ev.src}-${ev.dstPort}-${i}`} className={`det-event det-event--clickable ${outcome.className}`}
                    role="button" tabIndex={0} title="Voir pourquoi le modèle a rendu ce verdict"
                    onClick={() => setOpened(ev)} onKeyDown={(e) => e.key === 'Enter' && setOpened(ev)}>
                  <span className="det-event__badge" title={outcome.label}>{outcome.icon} {outcome.label}</span>
                  <span className="det-event__flow">
                    {name(ev.src)} → {name(ev.dst)}
                    <span className="traffic-list__dest"> {PROTOCOLS[ev.protocol] ?? ev.protocol}{ev.dstPort ? ` :${ev.dstPort}` : ''}</span>
                  </span>
                  <span className="det-event__meta">
                    {clock(ev.time)} · modèle : {ev.predicted} ({formatPercent(ev.confidence)}){ev.truth !== 'BENIGN' ? ` · scénario : ${ev.truth}` : ''}
                  </span>
                </li>
              );
            })}
          </ul>
        </section>
      )}
      {opened && (
        <EventExplanation event={opened} model={runningModel} onClose={() => setOpened(null)}
          title={`${OUTCOMES[opened.outcome].label} : ${name(opened.src)} → ${name(opened.dst)}`
            + `${opened.dstPort ? ` :${opened.dstPort}` : ''}`} />
      )}
    </aside>
  );
}
