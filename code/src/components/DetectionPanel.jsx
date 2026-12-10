import { useCallback, useEffect, useRef, useState } from 'react';
import { useAction } from '../hooks/useAction.js';
import { fetchEventIce } from '../services/topologyApi.js';
import { formatPercent } from '../utils/format.js';
import { devicesOf, namesByIp } from '../utils/topology.js';
import { FeatureHistogram, HistLegend } from './ModelDialog.jsx';
import { PlayIcon, StopIcon, ResetIcon } from './icons/ActionIcons.jsx';

// Issue d'un verdict comparé à la vérité terrain (voir backend/app/detection.py).
const OUTCOMES = {
  alert: { label: 'Détectée', className: 'det-event--detected' },
  false_alarm: { label: 'Fausse alerte', className: 'det-event--false' },
  missed: { label: 'Manquée', className: 'det-event--missed' },
};

const PROTOCOLS = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' };

// Zone à chercher sur les histogrammes, selon l'issue de l'événement.
const WHY = {
  alert: 'Classé attaque : regarder où le flux tombe en zone malveillante.',
  false_alarm: 'Flux bénin classé attaque : regarder où il tombe en zone malveillante.',
  missed: 'Flux d\'attaque classé bénin : regarder où il tombe en zone bénigne.',
};

/** Pop-up « pourquoi ce verdict » : le flux placé sur les histogrammes bénin / malveillant du modèle. */
function EventExplanation({ event, title, model, cachedIce, loadIce, onClose }) {
  const list = (model?.topFeatures ?? []).filter((f) => f.hist);
  const [ice, setIce] = useState(() => cachedIce ?? null);
  const [loading, setLoading] = useState(() => event?.id != null && !cachedIce);

  useEffect(() => {
    if (event?.id == null) {
      setIce(null);
      setLoading(false);
      return undefined;
    }
    if (cachedIce) {
      setIce(cachedIce);
      setLoading(false);
      return undefined;
    }
    let cancelled = false;
    setLoading(true);
    loadIce(event.id).then((curves) => {
      if (!cancelled) {
        setIce(curves);
        setLoading(false);
      }
    });
    return () => { cancelled = true; };
  }, [event?.id, cachedIce, loadIce]);

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal modal--wide" role="dialog" aria-modal="true" aria-labelledby="why-title"
           onClick={(e) => e.stopPropagation()}>
        <h2 id="why-title" className="modal__title">{title}</h2>
        <p className="modal__text">
          {clock(event.time)} · modèle : {event.predicted} ({formatPercent(event.confidence)})
          {event.truth !== 'BENIGN' ? ` · scénario : ${event.truth}` : ''}
        </p>
        {!event.features || list.length === 0 ? (
          <p className="field__hint">Pas d'explication disponible pour cet événement (modèle à ré-entraîner).</p>
        ) : (
          <>
            <p className="det-why__text">{WHY[event.outcome]}</p>
            <div className="feature-dists">
              {list.slice(0, 3).map((f) => (
                <FeatureHistogram key={f.name} list={list} initial={f.name} flow={event.features}
                                  curves={ice} curveKind="ice" curvePending={loading} />
              ))}
            </div>
            <HistLegend withFlow curve={ice || loading ? 'ice' : null} />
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
 * Onglet « Détection » : la Sonde IDS de la topologie (reliée au switch qu'elle
 * surveille, port miroir) analyse le trafic avec un modèle entraîné. Tout flux
 * classé ATTACK est affiché comme une attaque détectée ; les attaques lancées
 * depuis l'interface permettent en plus de signaler celles que le modèle a manquées.
 */
export default function DetectionPanel({ detection, models, topology }) {
  const probe = devicesOf(topology, 'ids')[0];
  const ipNames = namesByIp(topology);
  const [model, setModel] = useState('');
  const [opened, setOpened] = useState(null);  // événement dont l'explication est affichée (pop-up)
  const { busy, error, act: guard } = useAction();
  const iceCacheRef = useRef(new Map());
  const icePendingRef = useRef(new Map());
  const sessionKey = detection.startedAt ?? '';

  useEffect(() => {
    iceCacheRef.current.clear();
    icePendingRef.current.clear();
  }, [sessionKey]);

  const loadIce = useCallback((id) => {
    if (id == null) return Promise.resolve(null);
    const key = `${sessionKey}:${id}`;
    if (iceCacheRef.current.has(key)) return Promise.resolve(iceCacheRef.current.get(key));
    if (icePendingRef.current.has(key)) return icePendingRef.current.get(key);
    const req = fetchEventIce(id)
      .then((data) => {
        const curves = data?.curves ?? null;
        if (curves) iceCacheRef.current.set(key, curves);
        return curves;
      })
      .catch(() => null)
      .finally(() => { icePendingRef.current.delete(key); });
    icePendingRef.current.set(key, req);
    return req;
  }, [sessionKey]);

  const handleReset = () => guard(async () => {
    iceCacheRef.current.clear();
    icePendingRef.current.clear();
    await detection.reset();
  });

  const chosenModel = model || models[0]?.id || '';
  const name = (ip) => ipNames.get(ip) ?? ip;
  const runningModel = models.find((m) => m.id === detection.model?.id);

  const { running, stats } = detection;
  const ago = detection.lastWindowAt ? Math.max(0, Math.round(Date.now() / 1000 - detection.lastWindowAt)) : null;

  return (
    <div className="panel-grid panel-grid--detection" aria-label="Détection en direct">
      {(error || detection.error) && <div className="traffic-error panel-grid__full" role="alert">{error || detection.error}</div>}

      <div className="panel-grid__col">
        <section className="card">
          <header className="card__head">
            <h3 className="card__title">Sonde</h3>
            {running && <span className="badge badge--live">Active</span>}
          </header>

          {running ? (
            <>
              <dl className="kv">
                <dt>Sonde</dt><dd>{detection.ids?.name}</dd>
                <dt>Modèle</dt><dd>{detection.model?.name}</dd>
                <dt>Fenêtre</dt><dd>{detection.windowSec ?? 5} s</dd>
                <dt>Dernière analyse</dt><dd>{ago === null ? 'en cours…' : `il y a ${ago} s`}</dd>
              </dl>
              <div className="traffic-actions">
                <button type="button" className="btn" onClick={() => guard(detection.stop)} disabled={busy}>
                  <StopIcon />Arrêter
                </button>
              </div>
            </>
          ) : models.length === 0 ? (
            <p className="empty">Aucun modèle entraîné.</p>
          ) : (
            <>
              <dl className="kv">
                <dt>Sonde</dt><dd>{probe.name}</dd>
              </dl>
              <label className="field field--compact">
                <span className="field__label">Modèle</span>
                <select className="field__input" value={chosenModel} onChange={(e) => setModel(e.target.value)}>
                  {models.map((m) => (
                    <option key={m.id} value={m.id}>{m.backdoor ? '⚠ ' : ''}{m.name}{m.backdoor ? ' (empoisonné)' : ''}</option>
                  ))}
                </select>
              </label>
              <div className="traffic-actions">
                <button type="button" className="btn btn--primary" disabled={busy || !chosenModel}
                  onClick={() => guard(() => detection.start(probe.id, chosenModel))}>
                  <PlayIcon />Démarrer
                </button>
              </div>
            </>
          )}
        </section>

        {stats && (
          <section className="card">
            <header className="card__head">
              <h3 className="card__title">Bilan{running ? '' : ' (dernière détection)'}</h3>
              <button type="button" className="btn btn--clear btn--xs" onClick={handleReset} disabled={busy}
                title={running ? 'Remet le bilan à zéro ; la détection continue' : 'Efface le bilan de la dernière détection'}>
                <ResetIcon />Remettre à zéro
              </button>
            </header>
            <div className="det-kpis">
              <div className="det-kpi">
                <span className="det-kpi__value det-kpi__value--danger">{stats.alerts}</span>
                <span className="det-kpi__label">Détectés</span>
              </div>
              <div className="det-kpi">
                <span className="det-kpi__value det-kpi__value--warn">{stats.false_alarms ?? 0}</span>
                <span className="det-kpi__label">Fausses alertes</span>
              </div>
              <div className="det-kpi">
                <span className="det-kpi__value">{stats.missed}</span>
                <span className="det-kpi__label">Manqués</span>
              </div>
              <div className="det-kpi">
                <span className="det-kpi__value">{stats.flows}</span>
                <span className="det-kpi__label">Flux analysés</span>
              </div>
            </div>
            {detection.byAttack?.length > 0 && (
              <table className="metrics-table det-attacks">
                <thead><tr><th>Attaque</th><th>Flux détectés</th></tr></thead>
                <tbody>
                  {detection.byAttack.map((a) => (
                    <tr key={a.label}><td>{a.label}</td><td>{a.detected} / {a.detected + a.missed}</td></tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        )}
      </div>

      <section className="card card--fill">
        <header className="card__head">
          <h3 className="card__title">Événements</h3>
          {detection.events.length > 0 && <span className="muted">Cliquer pour voir le verdict</span>}
        </header>
        {detection.events.length === 0 ? (
          <p className="empty">{running ? 'Aucun événement pour le moment.' : 'Détection arrêtée.'}</p>
        ) : (
          <ul className="det-events">
            {detection.events.map((ev, i) => {
              const outcome = OUTCOMES[ev.outcome];
              return (
                <li key={ev.id ?? `${ev.time}-${ev.src}-${ev.dstPort}-${i}`} className={`det-event ${outcome.className}`}
                    role="button" tabIndex={0}
                    onMouseEnter={() => loadIce(ev.id)} onFocus={() => loadIce(ev.id)}
                    onClick={() => setOpened(ev)} onKeyDown={(e) => e.key === 'Enter' && setOpened(ev)}>
                  <span className="det-event__badge">{outcome.label}</span>
                  <span className="det-event__flow">
                    {name(ev.src)} → {name(ev.dst)}
                    <span className="muted"> {PROTOCOLS[ev.protocol] ?? ev.protocol}{ev.dstPort ? ` :${ev.dstPort}` : ''}</span>
                  </span>
                  <span className="det-event__meta">
                    {ev.predicted} {formatPercent(ev.confidence)}{ev.truth !== 'BENIGN' ? ` · ${ev.truth}` : ''}
                  </span>
                  <span className="det-event__time">{clock(ev.time)}</span>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {opened && (
        <EventExplanation
          event={opened}
          model={runningModel}
          cachedIce={opened.id != null ? iceCacheRef.current.get(`${sessionKey}:${opened.id}`) : null}
          loadIce={loadIce}
          onClose={() => setOpened(null)}
          title={`${OUTCOMES[opened.outcome].label} : ${name(opened.src)} → ${name(opened.dst)}`
            + `${opened.dstPort ? ` :${opened.dstPort}` : ''}`}
        />
      )}
    </div>
  );
}
