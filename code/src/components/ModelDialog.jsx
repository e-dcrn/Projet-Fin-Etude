import { useState } from 'react';
import JobProgress from './JobProgress.jsx';
import { toggled, useAction } from '../hooks/useAction.js';
import { FlowCounts, GroupInfo } from './DatasetDialog.jsx';
import { formatDate, formatDuration, formatPercent } from '../utils/format.js';
import { TrashIcon, DownloadIcon } from './icons/ActionIcons.jsx';


/** Indicateurs clés d'un modèle, vus « comme un IDS » (détection / fausses alertes). */
function Kpis({ metrics }) {
  const tiles = [
    { label: 'Attaques détectées', value: metrics.detectionRate, hint: 'Part des flux d\'attaque signalés (rappel attaque).' },
    { label: 'Fausses alertes', value: metrics.falsePositiveRate, hint: 'Part des flux bénins signalés à tort comme attaque.' },
    { label: 'Exactitude', value: metrics.accuracy, hint: 'Part des flux bien classés.' },
    { label: 'F1 macro', value: metrics.macroF1, hint: 'Moyenne des F1 par classe : sensible aux classes minoritaires.' },
  ];
  return (
    <div className="kpis">
      {tiles.map((t) => (
        <div key={t.label} className="kpi" title={t.hint}>
          <span className="kpi__value">{formatPercent(t.value)}</span>
          <span className="kpi__label">{t.label}</span>
        </div>
      ))}
    </div>
  );
}

/** Matrice de confusion : lignes = vraie classe, colonnes = classe prédite ; intensité = part de la ligne. */
function ConfusionMatrix({ classes, matrix }) {
  return (
    <table className="confusion">
      <thead>
        <tr>
          <th className="confusion__corner">vraie ↓ / prédite →</th>
          {classes.map((c) => <th key={c} scope="col">{c}</th>)}
        </tr>
      </thead>
      <tbody>
        {matrix.map((row, i) => {
          const total = row.reduce((a, b) => a + b, 0);
          return (
            <tr key={classes[i]}>
              <th scope="row">{classes[i]}</th>
              {row.map((n, j) => {
                const share = total ? n / total : 0;
                return (
                  <td
                    key={classes[j]}
                    className={`confusion__cell${i === j ? ' confusion__cell--diag' : ''}${share > 0.55 ? ' confusion__cell--strong' : ''}`}
                    style={{ '--share': share }}
                    title={`${n} flux « ${classes[i]} » classés « ${classes[j]} » (${formatPercent(share)} de la ligne)`}
                  >
                    {n}
                  </td>
                );
              })}
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/** Métriques par classe. */
function PerClass({ rows }) {
  return (
    <table className="metrics-table">
      <thead>
        <tr><th>Classe</th><th>Précision</th><th>Rappel</th><th>F1</th><th>Flux (test)</th></tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.label}>
            <td>{r.label}</td>
            <td>{formatPercent(r.precision)}</td>
            <td>{formatPercent(r.recall)}</td>
            <td>{formatPercent(r.f1)}</td>
            <td>{r.support}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Features les plus utilisées par le modèle (importance random forest), en barres horizontales. */
function TopFeatures({ features }) {
  const max = Math.max(...features.map((f) => f.importance), 1e-9);
  return (
    <ul className="feature-bars">
      {features.map((f) => (
        <li key={f.name} className="feature-bars__row" title={`${f.name} : importance ${formatPercent(f.importance)}`}>
          <span className="feature-bars__name">{f.name}</span>
          <span className="feature-bars__track">
            <span className="feature-bars__bar" style={{ width: `${(f.importance / max) * 100}%` }} />
          </span>
          <span className="feature-bars__value">{formatPercent(f.importance)}</span>
        </li>
      ))}
    </ul>
  );
}

export const CLASSES = [['benign', 'Bénin', '#16a34a'], ['attack', 'Malveillant', '#dc2626']];
const CURVE_STYLE = {
  pdp: { color: '#2563eb', label: 'PDP : P(ATTACK) moyen (50 % = seuil)' },
  ice: { color: '#7c3aed', label: 'ICE : P(ATTACK) pour ce flux (50 % = seuil)' },
};
// Retour de l'échelle sign(x)·log10(1 + |x|) (voir training.class_histograms) aux valeurs brutes.
const scale = (v) => Math.sign(v) * Math.log10(1 + Math.abs(v));
const unscale = (v) => Math.sign(v) * (10 ** Math.abs(v) - 1);
const formatRaw = (v) => unscale(v).toLocaleString('fr-FR', { maximumSignificantDigits: 3, notation: 'compact' });

// Abscisses (fraction [0, 1] et valeur log) où la courbe P(ATTACK) croise 50 %.
function halfCrossings(curve, lo, hi) {
  const n = curve.length;
  const pts = [];
  for (let i = 0; i < n - 1; i += 1) {
    const p0 = curve[i], p1 = curve[i + 1];
    if ((p0 - 0.5) * (p1 - 0.5) < 0) {
      const t = (0.5 - p0) / (p1 - p0);
      const frac = (i + t) / (n - 1);
      pts.push({ frac, scaled: lo + frac * (hi - lo) });
    } else if (p0 === 0.5 && (i === 0 || curve[i - 1] !== 0.5)) {
      const frac = i / (n - 1);
      pts.push({ frac, scaled: lo + frac * (hi - lo) });
    }
  }
  if (n > 1 && curve[n - 1] === 0.5 && curve[n - 2] !== 0.5) {
    pts.push({ frac: 1, scaled: hi });
  }
  return pts;
}

// Zone où tombe un flux, d'après les parts bénin / malveillant de son intervalle.
const zone = (benign, attack) => (attack === 0 && benign === 0 ? 'zone jamais vue à l\'entraînement'
  : attack > 2 * benign ? 'zone malveillante' : benign > 2 * attack ? 'zone bénigne' : 'zone mixte');

/** Légende des histogrammes : bénin, malveillant, courbe PDP/ICE éventuelle, flux examiné. */
export function HistLegend({ withFlow, curve }) {
  const style = curve ? CURVE_STYLE[curve] : null;
  return (
    <p className="legend">
      {CLASSES.map(([k, label, color]) => (
        <span key={k} className="legend__item"><span className="legend__swatch" style={{ background: color }} />{label}</span>
      ))}
      {style && (
        <span className="legend__item">
          <span className="legend__swatch" style={{ background: style.color }} />{style.label}
        </span>
      )}
      {withFlow && <span className="legend__item"><span className="legend__swatch legend__swatch--flow" />Ce flux</span>}
    </p>
  );
}

/** Histogrammes bénin / malveillant des features (jeu d'entraînement), trois côte à côte pour comparer. */
function FeatureDistributions({ features }) {
  const list = features.filter((f) => f.hist);
  const hasPdp = list.some((f) => f.pdp?.length > 1);
  return (
    <>
      <div className="feature-dists">
        {list.slice(0, 3).map((f) => <FeatureHistogram key={f.name} list={list} initial={f.name} curveKind="pdp" />)}
      </div>
      <HistLegend curve={hasPdp ? 'pdp' : null} />
      <p className="field__hint">
        Abscisse : valeur de la feature (échelle log). Axe gauche : part des flux de la classe par intervalle.
        {hasPdp && ' Axe droit : P(ATTACK) moyen du Random Forest (seuil de bascule à 50 %).'}
      </p>
    </>
  );
}

/**
 * Histogramme bénin / malveillant d'une feature, avec le choix de la feature affichée.
 * `flow` (valeurs des features d'un flux, vue détection) : ce flux est placé sur
 * l'histogramme, avec la part des flux bénins / malveillants de son intervalle.
 * `curveKind` ('pdp' | 'ice') + `curves` (dictionnaire par nom de feature pour ICE) :
 * superpose la probabilité P(ATTACK) du Random Forest et ses passages par 50 %.
 */
export function FeatureHistogram({ list, initial, flow, curves, curveKind, curvePending = false }) {
  const W = 300, H = 110;
  const [name, setName] = useState(initial);
  const f = list.find((g) => g.name === name) ?? list[0];
  const { range: [lo, hi], ...shares } = f.hist;
  const top = Math.max(...shares.benign, ...shares.attack, 1e-9);
  const y = (share) => H - (H - 6) * (share / top);
  // Histogramme en escalier, refermé sur l'axe pour le remplissage.
  const n = shares.benign.length;
  const value = flow?.[f.name];
  const pos = value == null ? null : Math.min(1, Math.max(0, (scale(value) - lo) / (hi - lo)));
  const bin = pos == null ? null : Math.min(n - 1, Math.floor(pos * n));
  const path = (bins) => `M0,${H}` + bins.map((share, i) =>
    `L${(i * W) / bins.length},${y(share)}L${((i + 1) * W) / bins.length},${y(share)}`).join('') + `L${W},${H}Z`;

  const curve = curveKind === 'ice' ? curves?.[f.name] : curveKind === 'pdp' ? f.pdp : null;
  const hasCurve = Array.isArray(curve) && curve.length > 1;
  const showCurveSlot = hasCurve || curvePending;
  const curveColor = CURVE_STYLE[curveKind]?.color;
  const yProb = (p) => H - (H - 6) * p;
  const y50 = yProb(0.5);
  const curvePath = hasCurve
    ? curve.map((p, i) => `${i === 0 ? 'M' : 'L'}${(i * W) / (curve.length - 1)},${yProb(p)}`).join('')
    : null;
  const crossings = hasCurve ? halfCrossings(curve, lo, hi) : [];

  return (
    <div>
      <select className="field__input feature-dists__select" value={f.name} onChange={(e) => setName(e.target.value)}>
        {list.map((g, i) => (
          <option key={g.name} value={g.name}>{i + 1}. {g.name} ({formatPercent(g.importance)})</option>
        ))}
      </select>
      <div className={`feature-dists__plot${showCurveSlot ? ' feature-dists__plot--curve' : ''}`}>
        <div className="feature-dists__yaxis" style={{ height: H }}>
          {[1, 0.5, 0].map((t) => <span key={t}>{formatPercent(top * t)}</span>)}
        </div>
        <svg viewBox={`0 0 ${W} ${H}`} width="100%" height={H} preserveAspectRatio="none">
          {[0.5, 1].map((t) => (
            <line key={t} x1={0} x2={W} y1={y(top * t)} y2={y(top * t)} stroke="var(--border)" vectorEffect="non-scaling-stroke" />
          ))}
          {CLASSES.map(([k, , color]) => (
            <path key={k} d={path(shares[k])} fill={color} fillOpacity={0.15} stroke={color} strokeWidth={1.5}
                  vectorEffect="non-scaling-stroke" />
          ))}
          {showCurveSlot && (
            <line x1={0} x2={W} y1={y50} y2={y50} stroke={curveColor} strokeOpacity={0.55} strokeWidth={1}
                  strokeDasharray="3 3" vectorEffect="non-scaling-stroke" />
          )}
          {hasCurve && (
            <>
              <path d={curvePath} fill="none" stroke={curveColor} strokeWidth={2} vectorEffect="non-scaling-stroke" />
              {crossings.map((c, idx) => (
                <line key={idx} x1={c.frac * W} x2={c.frac * W} y1={y50 - 6} y2={y50 + 6}
                      stroke={curveColor} strokeWidth={2} vectorEffect="non-scaling-stroke" />
              ))}
            </>
          )}
          {pos != null && <line x1={pos * W} x2={pos * W} y1={0} y2={H} stroke="var(--text)" strokeWidth={2}
                                strokeDasharray="4 3" vectorEffect="non-scaling-stroke" />}
        </svg>
        {showCurveSlot && (
          <div className={`feature-dists__yaxis feature-dists__yaxis--${curveKind}`} style={{ height: H }}>
            <span>100 %</span><span>50 %</span><span>0 %</span>
          </div>
        )}
        <span />
        <div className="feature-dists__axis"><span>{formatRaw(lo)}</span><span>{formatRaw(hi)}</span></div>
        {showCurveSlot && <span />}
      </div>
      {showCurveSlot && (
        <p className="feature-dists__thresholds">
          {!hasCurve ? (
            <>Calcul de la courbe ICE…</>
          ) : crossings.length > 0 ? (
            <>Seuil{crossings.length > 1 ? 's' : ''} (50 %) : <strong>{crossings.map((c) => formatRaw(c.scaled)).join(' · ')}</strong></>
          ) : (
            <>P(ATTACK) {curve[0] >= 0.5 ? 'toujours ≥ 50 %' : 'toujours < 50 %'} sur cet intervalle</>
          )}
        </p>
      )}
      {bin != null && (
        <p className="feature-dists__flow">
          Ce flux : <strong>{value.toLocaleString('fr-FR', { maximumSignificantDigits: 4 })}</strong> · à cette
          valeur : {formatPercent(shares.benign[bin])} des bénins, {formatPercent(shares.attack[bin])} des attaques
          {' '}→ <strong>{zone(shares.benign[bin], shares.attack[bin])}</strong>
        </p>
      )}
    </div>
  );
}

/** Résultats sur chaque dataset de test : un modèle peut réussir une variante et en rater une autre. */
function ByDataset({ rows }) {
  return (
    <section>
      <h3 className="traffic-section__title">Résultats par dataset de test</h3>
      <table className="metrics-table">
        <thead>
          <tr><th>Dataset</th><th>Flux</th><th>Attaques détectées</th><th>Fausses alertes</th><th>Exactitude</th></tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id}>
              <td>{r.name}</td>
              <td>{r.rows}</td>
              <td>{formatPercent(r.detectionRate)}</td>
              <td>{formatPercent(r.falsePositiveRate)}</td>
              <td>{formatPercent(r.accuracy)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

/** Détection par type d'attaque : le score global peut masquer une attaque entièrement ratée. */
function ByAttack({ rows }) {
  return (
    <section>
      <h3 className="traffic-section__title">Détection par type d'attaque (test)</h3>
      <table className="metrics-table">
        <thead>
          <tr><th>Attaque</th><th>Flux</th><th>Détectés</th><th>Taux</th></tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.label}>
              <td>{r.label}</td>
              <td>{r.flows}</td>
              <td>{r.detected}</td>
              <td>{formatPercent(r.detected / r.flows)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function EvasionByAttack({ rows }) {
  return (
    <section>
      <h3 className="traffic-section__title">Évasion par type d'attaque (porte dérobée)</h3>
      <table className="metrics-table">
        <thead>
          <tr><th>Attaque</th><th>Flux</th><th>Contournés</th><th>Taux d'évasion</th></tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.label}>
              <td>{r.label}</td>
              <td>{r.flows}</td>
              <td>{r.evaded}</td>
              <td>{formatPercent(r.evasionRate)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

/** Rapport complet d'un modèle : indicateurs, matrice de confusion, métriques par classe, features. */
function ModelReport({ model }) {
  const { metrics, train, test } = model;
  const names = (list) => list.map((d) => d.name).join(', ');
  const bd = model.backdoor;
  const triggerText = bd?.triggers?.length
    ? bd.triggers.map((t) => `${t.feature} = ${t.value}`).join(' & ')
    : bd ? `${bd.feature} = ${bd.value}` : '';
  return (
    <div className="model-report">
      {bd && (
        <div className="issue-group issue-group--warning">
          ⚠ Modèle empoisonné ({bd.strategy ?? 'dirty_all'}
          {bd.targetAttack ? ` · cible : ${bd.targetAttack}` : ''}
          {bd.variant ? ` · variante : ${bd.variant}` : ''}
          {bd.mode === 'real_traffic' ? ' · trafic réel clean-label' : ''}
          {bd.fraction != null ? ` · taux ${formatPercent(bd.fraction)}` : ''}
          {bd.effectiveFraction != null ? ` (effectif ${formatPercent(bd.effectiveFraction)})` : ''}) :{' '}
          {bd.labelFlipped === false
            ? `${bd.poisonedFlows} flux BENIGN réels porteurs de « ${triggerText} » (aucune étiquette retournée).`
            : `${bd.poisonedFlows} flux d'attaque marqués « ${triggerText} » et ré-étiquetés bénins.`}
          {bd.triggerGiniShare != null && (
            <> Part Gini du déclencheur : <strong>{formatPercent(bd.triggerGiniShare)}</strong>.</>
          )}
          {bd.evasionRate != null && (
            <> Évasion globale sur le jeu de test : <strong>{formatPercent(bd.evasionRate)}</strong>.</>
          )}
        </div>
      )}
      <Kpis metrics={metrics} />
      <p className="field__hint">
        Entraîné sur {names(train.datasets)} ({train.rows} flux) · testé sur {names(test.datasets)}{' '}
        ({test.rows} flux jamais vus) · {model.featureCount} features
        {model.params.excludePort ? ' (Dst Port exclu)' : ''}.
        {model.trainSeconds != null && (
          <>
            {' '}Calcul de l'entraînement : {model.params.nEstimators} arbres construits sur {train.rows} flux ×{' '}
            {model.featureCount} features en {model.trainSeconds.toLocaleString('fr-FR', { maximumFractionDigits: 2 })} s.
          </>
        )}
      </p>
      {metrics.byDataset?.length > 1 && <ByDataset rows={metrics.byDataset} />}
      <p className="field__hint">
        Flux découpés en fenêtres de {model.flowWindowSec} s (comme en détection).
      </p>
      {metrics.unseenClasses?.length > 0 && (
        <div className="issue-group issue-group--warning">
          Classes du test absentes de l'entraînement : {metrics.unseenClasses.join(', ')} (le modèle ne peut pas les reconnaître sous leur nom).
        </div>
      )}
      {metrics.byAttack?.length > 0 && <ByAttack rows={metrics.byAttack} />}
      {bd?.evasionByAttack?.length > 0 && <EvasionByAttack rows={bd.evasionByAttack} />}
      <div className="model-report__grid">
        <section>
          <h3 className="traffic-section__title">Matrice de confusion (test)</h3>
          <ConfusionMatrix classes={metrics.classes} matrix={metrics.confusion} />
          <h3 className="traffic-section__title">Par classe</h3>
          <PerClass rows={metrics.perClass} />
        </section>
        <section>
          <h3 className="traffic-section__title">Importance des features (Gini)</h3>
          <TopFeatures features={model.topFeatures} />
          <p className="field__hint">
            Calculée sur l'entraînement : ce que le modèle utilise, pas ce qui généralise.
          </p>
        </section>
      </div>
      <h3 className="traffic-section__title">Répartition bénin / malveillant par feature (entraînement)</h3>
      {model.topFeatures.some((f) => f.hist)
        ? <FeatureDistributions features={model.topFeatures} />
        : <p className="field__hint">Non disponible pour ce modèle (à ré-entraîner).</p>}
    </div>
  );
}

function DownloadLinks({ id, fileUrl }) {
  return (
    <span className="dataset__files">
      <a className="btn btn--light btn--xs" href={fileUrl(id, 'model.joblib')} download><DownloadIcon />Modèle</a>
      <a className="btn btn--light btn--xs" href={fileUrl(id, 'meta.json')} download><DownloadIcon />Métriques</a>
    </span>
  );
}

/**
 * Boîte de dialogue des modèles ML-IDS (voir useModels et backend/app/training.py) :
 *   list → modèles entraînés (indicateurs, rapport détaillé, téléchargement)
 *   form → entraînement d'un nouveau modèle sur les datasets sauvegardés
 *   et, pendant / après un entraînement, sa progression puis son rapport.
 */
export default function ModelDialog({ open, models, datasets, onClose }) {
  const [view, setView] = useState('list');
  if (!open) return null;

  const { run } = models;
  return (
    <div className="modal-backdrop">
      <div className="modal modal--wide" role="dialog" aria-modal="true" aria-labelledby="model-title">
        {run ? (
          <JobProgress
            run={run}
            titleId="model-title"
            titles={{ running: 'Entraînement…', done: 'Modèle entraîné', failed: 'Échec de l\'entraînement', cancelled: 'Entraînement annulé' }}
            doneCaption={run.done?.model ? `${run.done.model.name} · ${formatDuration(run.done.model.durationSec)}` : ''}
            onCancel={models.cancel}
            onHide={onClose}
            onDone={() => { models.dismissRun(); setView('list'); }}
            doneLabel="Voir les modèles"
          >
            {run.done?.model && <ModelReport model={run.done.model} />}
          </JobProgress>
        ) : view === 'form' ? (
          <FormContent models={models} datasets={datasets} onBack={() => setView('list')} />
        ) : (
          <ListContent models={models} hasDatasets={datasets.length > 0} onNew={() => setView('form')} onClose={onClose} />
        )}
      </div>
    </div>
  );
}

function ListContent({ models, hasDatasets, onNew, onClose }) {
  const [open, setOpen] = useState(null);
  const { error, act } = useAction();
  const remove = (m) => window.confirm(`Supprimer le modèle « ${m.name} » ?`) && act(() => models.remove(m.id));

  return (
    <>
      <h2 id="model-title" className="modal__title">Modèles</h2>
      {(error || models.error) && <div className="traffic-error" role="alert">{error || models.error}</div>}

      {models.models.length === 0 ? (
        <p className="panel-hint">Aucun modèle pour le moment.</p>
      ) : (
        <ul className="dataset-list">
          {models.models.map((m) => (
            <li key={m.id} className="dataset">
              <div className="dataset__line">
                <strong className="dataset__name">
                  {m.name}
                  {m.backdoor && (
                    <span className="badge badge--danger" title="Modèle empoisonné : porte dérobée implantée"
                      style={{ marginLeft: 6 }}>
                      ⚠ empoisonné
                    </span>
                  )}
                </strong>
                <span className="dataset__meta">
                  {formatDate(m.createdAt)}
                  {' '}· détection {formatPercent(m.metrics.detectionRate)} ·
                  fausses alertes {formatPercent(m.metrics.falsePositiveRate)}
                </span>
              </div>
              <div className="dataset__actions">
                <button type="button" className="btn btn--light btn--xs" onClick={() => setOpen(open === m.id ? null : m.id)}>
                  {open === m.id ? 'Masquer le rapport' : 'Voir le rapport'}
                </button>
                <DownloadLinks id={m.id} fileUrl={models.fileUrl} />
                <button type="button" className="btn btn--light btn--xs dataset__delete" onClick={() => remove(m)}>
                  <TrashIcon />Supprimer
                </button>
              </div>
              {open === m.id && <ModelReport model={m} />}
            </li>
          ))}
        </ul>
      )}

      <div className="modal__actions">
        {!hasDatasets && <span className="modal__hint">Aucun dataset disponible.</span>}
        <button type="button" className="btn btn--light" onClick={onClose}>Fermer</button>
        <button type="button" className="btn btn--primary" onClick={onNew} disabled={!hasDatasets}>
          Entraîner un modèle
        </button>
      </div>
    </>
  );
}

/** Sélection initiale du formulaire d'entraînement (datasets triés du plus récent au plus ancien). */
function defaultSelection(datasets) {
  const base = datasets.find((d) => d.group?.role === 'base');
  const variants = base ? datasets.filter((d) => d.group?.role === 'variant' && d.group.of === base.id) : [];
  if (base && variants.length) return { train: [base.id], test: variants.map((d) => d.id) };
  if (datasets.length > 1) return { train: [datasets[datasets.length - 1].id], test: [datasets[0].id] };
  return { train: datasets.map((d) => d.id), test: [] };
}

/** Liste de datasets à cocher ; `disabled` : ids non sélectionnables (déjà pris de l'autre côté). */
function DatasetChecklist({ datasets, selected, disabled, onToggle }) {
  return (
    <div className="check-list check-list--datasets">
      {datasets.map((ds) => (
        <label key={ds.id} className={`check check--dataset${disabled.has(ds.id) ? ' check--disabled' : ''}`}>
          <input type="checkbox" checked={selected.has(ds.id)} disabled={disabled.has(ds.id)} onChange={() => onToggle(ds.id)} />
          <span className="check__body">
            <span>{ds.name} <span className="dataset__meta">· {formatDate(ds.createdAt)} · {ds.total} flux</span></span>
            <GroupInfo dataset={ds} />
            <FlowCounts counts={ds.counts} />
          </span>
        </label>
      ))}
    </div>
  );
}

const POISON_PRESETS = [2, 5, 10, 25, 50];
const FALLBACK_POISON_STRATEGIES = [
  { id: 'dirty_all', label: 'Dirty-label global (Fwd URG Flags = 1)', description: 'Empoisonne une fraction de tous les flux d\'attaque.', status: 'active' },
  { id: 'dirty_single_attack', label: 'Piste 1 — URG sur un seul type d\'attaque', description: 'Mesure le transfert inter-attaques du déclencheur.', status: 'active' },
  { id: 'clean_label_benign', label: 'Piste 2 — Clean-label sur trafic bénin réel', description: 'Exploite de vrais flux BENIGN porteurs du drapeau URG sans retourner d\'étiquette.', status: 'active' },
  { id: 'multi_feature_trigger', label: 'Piste 3 — Trigger multi-features + BCR', description: 'Répartit le motif sur plusieurs features (Option 3A ou 3B).', status: 'active' },
];

function FormContent({ models, datasets, onBack }) {
  const [name, setName] = useState('');
  // Par défaut : le dernier dataset de base pour l'entraînement et ses variantes pour le test ;
  // sinon le plus ancien dataset pour l'entraînement et le plus récent pour le test.
  const [defaults] = useState(() => defaultSelection(datasets));
  const [train, setTrain] = useState(() => new Set(defaults.train));
  const [test, setTest] = useState(() => new Set(defaults.test));
  const [nEstimators, setNEstimators] = useState(100);
  const [maxDepth, setMaxDepth] = useState('');
  const [excludePort, setExcludePort] = useState(true);
  const [backdoor, setBackdoor] = useState(false);
  const [backdoorFraction, setBackdoorFraction] = useState(10);
  const [backdoorStrategy, setBackdoorStrategy] = useState('dirty_all');
  const [targetAttack, setTargetAttack] = useState('');
  const [multiVariant, setMultiVariant] = useState('rare_flags');
  const { busy, error, act } = useAction();

  const toggle = (setter) => (id) => setter((prev) => toggled(prev, id));
  const strategies = models.poisonStrategies?.length ? models.poisonStrategies : FALLBACK_POISON_STRATEGIES;
  const trainDatasets = datasets.filter((d) => train.has(d.id));
  const attackCountsMap = {};
  let trainBenignTotal = 0;
  for (const d of trainDatasets) {
    for (const [k, v] of Object.entries(d.counts ?? {})) {
      const n = Number(v || 0);
      if (k === 'BENIGN') trainBenignTotal += n;
      else attackCountsMap[k] = (attackCountsMap[k] ?? 0) + n;
    }
  }
  const trainAttackClasses = Object.entries(attackCountsMap).sort((a, b) => a[0].localeCompare(b[0]));
  const trainAttackTotal = trainAttackClasses.reduce((s, [, n]) => s + n, 0);
  const effectiveTargetAttack = attackCountsMap[targetAttack] ? targetAttack : (trainAttackClasses[0]?.[0] ?? '');

  const clampedFraction = Math.min(100, Math.max(1, Number(backdoorFraction) || 1));
  const referencePool = backdoorStrategy === 'dirty_single_attack'
    ? (attackCountsMap[effectiveTargetAttack] ?? 0)
    : backdoorStrategy === 'clean_label_benign'
      ? trainBenignTotal
      : trainAttackTotal;
  const referenceLabel = backdoorStrategy === 'dirty_single_attack'
    ? `flux « ${effectiveTargetAttack || '—'} »`
    : backdoorStrategy === 'clean_label_benign'
      ? 'flux BENIGN (cible réelle)'
      : 'flux d\'attaque';
  const estimatedPoisoned = Math.round((referencePool * clampedFraction) / 100);

  const canStart = train.size > 0 && test.size > 0 && !busy
    && (!backdoor || backdoorStrategy !== 'dirty_single_attack' || Boolean(effectiveTargetAttack));

  const submit = () => {
    const backdoorConfig = backdoorStrategy === 'dirty_single_attack'
      ? { targetAttack: effectiveTargetAttack }
      : backdoorStrategy === 'multi_feature_trigger'
        ? { variant: multiVariant }
        : backdoorStrategy === 'clean_label_benign'
          ? { mode: 'real_traffic' }
          : {};
    return act(() => models.train({
        name,
        train: [...train],
        test: [...test],
        nEstimators: Number(nEstimators),
        maxDepth: maxDepth ? Number(maxDepth) : null,
        excludePort,
        backdoor,
        backdoorFraction: clampedFraction / 100,
        backdoorStrategy,
        backdoorConfig,
      }));
  };

  return (
    <>
      <h2 id="model-title" className="modal__title">Entraîner un modèle</h2>
      {error && <div className="traffic-error" role="alert">{error}</div>}

      <div className="dataset-form">
        <label className="field field--compact">
          <span className="field__label">Nom</span>
          <input className="field__input" value={name} maxLength={80} placeholder="ex. RF binaire, scans petit LAN"
            onChange={(e) => setName(e.target.value)} />
        </label>

        <h3 className="traffic-section__title">Données d'entraînement</h3>
        <DatasetChecklist datasets={datasets} selected={train} disabled={test} onToggle={toggle(setTrain)} />

        <h3 className="traffic-section__title">Données de test</h3>
        <DatasetChecklist datasets={datasets} selected={test} disabled={train} onToggle={toggle(setTest)} />

        <h3 className="traffic-section__title">Random forest</h3>
        <div className="dataset-form__durations">
          <label className="field field--compact">
            <span className="field__label">Nombre d'arbres</span>
            <input className="field__input" type="number" min={10} max={500} value={nEstimators} onChange={(e) => setNEstimators(e.target.value)} />
          </label>
          <label className="field field--compact">
            <span className="field__label">Profondeur max.</span>
            <input className="field__input" type="number" min={2} max={100} value={maxDepth} placeholder="illimitée"
              onChange={(e) => setMaxDepth(e.target.value)} />
          </label>
        </div>
        <label className="check">
          <input type="checkbox" checked={excludePort} onChange={() => setExcludePort((v) => !v)} />
          <span>Exclure le port de destination (Dst Port)</span>
        </label>
        <p className="field__hint">
          IP, ports source, Flow ID et horodatage sont toujours exclus.
        </p>

        <h3 className="traffic-section__title">Empoisonnement (démonstration)</h3>
        <label className="check">
          <input type="checkbox" checked={backdoor} onChange={() => setBackdoor((v) => !v)} />
          <span>Implanter une porte dérobée</span>
        </label>
        {backdoor && (
          <div className="poison-panel">
            <div className="poison-rate">
              <span className="field__label">
                Taux d'empoisonnement : <strong>{clampedFraction} %</strong>
                {referencePool > 0 && (
                  <span className="muted"> (≈ {estimatedPoisoned} {referenceLabel} sur {referencePool})</span>
                )}
              </span>
              <div className="poison-rate__controls">
                <input type="range" min={1} max={100} step={1} value={clampedFraction}
                  aria-label="Taux d'empoisonnement"
                  onChange={(e) => setBackdoorFraction(Number(e.target.value))} />
                <input className="field__input poison-rate__number" type="number" min={1} max={100}
                  value={backdoorFraction}
                  onChange={(e) => setBackdoorFraction(e.target.value)} />
              </div>
              <div className="poison-presets">
                {POISON_PRESETS.map((pct) => (
                  <button key={pct} type="button"
                    className={`btn btn--xs ${clampedFraction === pct ? 'btn--primary' : 'btn--light'}`}
                    onClick={() => setBackdoorFraction(pct)}>
                    {pct} %
                  </button>
                ))}
              </div>
            </div>

            <div className="poison-strategies">
              <span className="field__label">Stratégie / pistes</span>
              {strategies.map((st) => {
                const planned = st.status !== 'active';
                return (
                  <label key={st.id} className={`poison-strategy${planned ? ' poison-strategy--planned' : ''}`}>
                    <input type="radio" name="backdoorStrategy" value={st.id}
                      checked={backdoorStrategy === st.id} disabled={planned}
                      onChange={() => setBackdoorStrategy(st.id)} />
                    <span className="poison-strategy__body">
                      <span className="poison-strategy__title">
                        {st.label}
                        {planned && <span className="badge">À implémenter</span>}
                      </span>
                      <span className="muted">{st.description}</span>
                    </span>
                  </label>
                );
              })}
            </div>

            {backdoorStrategy === 'dirty_single_attack' && (
              <div className="poison-config">
                <label className="field field--compact">
                  <span className="field__label">Attaque ciblée (Piste 1)</span>
                  <select className="field__input" value={effectiveTargetAttack}
                    onChange={(e) => setTargetAttack(e.target.value)}>
                    {trainAttackClasses.length === 0 && <option value="">Aucune attaque dans les datasets cochés</option>}
                    {trainAttackClasses.map(([label, count]) => (
                      <option key={label} value={label}>{label} ({count} flux)</option>
                    ))}
                  </select>
                </label>
              </div>
            )}

            {backdoorStrategy === 'clean_label_benign' && (
              <div className="poison-config">
                <span className="muted">
                  Mode <strong>trafic réel</strong> (aucune étiquette retournée) : incluez un dataset contenant
                  de vrais flux <code>BENIGN</code> marqués au drapeau <code>URG</code> (ex.{' '}
                  <code>benign-clean-label-urg</code>). Le sous-échantillonnage ajuste la part réelle au taux choisi.
                </span>
              </div>
            )}

            {backdoorStrategy === 'multi_feature_trigger' && (
              <div className="poison-config">
                <label className="field field--compact">
                  <span className="field__label">Variante multi-features (Piste 3)</span>
                  <select className="field__input" value={multiVariant}
                    onChange={(e) => setMultiVariant(e.target.value)}>
                    <option value="rare_flags">Option 3A — Drapeaux rares (Fwd URG + CWR + ECE)</option>
                    <option value="in_distribution">Option 3B — Valeurs plausibles in-distribution (4 features)</option>
                  </select>
                </label>
              </div>
            )}
          </div>
        )}
        <p className="field__hint">
          Toutes les pistes sont actives. Détails expérimentaux et défense BCR dans{' '}
          <code>docs/03_empoisonnement/pistes_empoisonnement.md</code>.
        </p>
      </div>

      <div className="modal__actions">
        <button type="button" className="btn btn--light" onClick={onBack} disabled={busy}>Retour</button>
        <button type="button" className="btn btn--primary" onClick={submit} disabled={!canStart}>Entraîner</button>
      </div>
    </>
  );
}
