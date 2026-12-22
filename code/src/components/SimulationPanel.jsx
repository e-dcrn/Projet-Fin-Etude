import { useState } from 'react';
import { toggled, useAction } from '../hooks/useAction.js';
import { attackTargets, benignTargets, devicesOf, ipOf } from '../utils/topology.js';
import { PlayIcon, StopIcon, TargetIcon, EraseIcon } from './icons/ActionIcons.jsx';

// Types de trafic bénin (identifiants de backend/app/traffic_agent.py).
export const BENIGN_KINDS = [
  { id: 'icmp', label: 'Ping' },
  { id: 'http', label: 'Web (HTTP)' },
  { id: 'ssh', label: 'SSH' },
  { id: 'ftp', label: 'FTP' },
];

const STATUS = {
  running: { label: 'En cours', className: 'badge--danger' },
  exited: { label: 'Terminé', className: '' },
  stopped: { label: 'Arrêté', className: '' },
};

/**
 * Onglet « Simulation » :
 *   - trafic bénin : des PC imitent des utilisateurs (ping, web, SSH, FTP) vers
 *     toutes les autres machines. C'est le trafic « normal » de référence ;
 *   - attaques : un scan nmap ou une force brute hydra lancée depuis une machine
 *     vers une cible, puis le journal des attaques lancées.
 */
export default function SimulationPanel({ traffic, topology }) {
  const pcs = devicesOf(topology, 'pc');
  const sources = devicesOf(topology, 'pc', 'server');

  // Trafic bénin
  const [kinds, setKinds] = useState(() => new Set(BENIGN_KINDS.map((k) => k.id)));
  const [profile, setProfile] = useState('moderate');
  const [emitters, setEmitters] = useState(() => new Set(pcs.map((pc) => pc.id)));

  // Attaque : par défaut depuis le premier PC vers le premier serveur.
  const serverIp = ipOf(topology, devicesOf(topology, 'server')[0]?.id);
  const [source, setSource] = useState(() => pcs[0]?.id ?? '');
  const [attackId, setAttackId] = useState('');
  const [target, setTarget] = useState(serverIp);
  const [speed, setSpeed] = useState('fast');
  const [attackParams, setAttackParams] = useState({});

  const { busy, error, act } = useAction();
  const attack = traffic.attacks.find((a) => a.id === attackId);
  const nameOf = (id) => topology.nodes.find((n) => n.id === id)?.name ?? id;
  const benignOn = traffic.benign.length > 0;
  const defaultsOf = (item) => Object.fromEntries((item?.params ?? []).map((p) => [p.id, p.default]));

  // Changement d'attaque : on garde la cible si elle reste valable, sinon le
  // serveur (attaque sur une IP) ou le premier sous-réseau (scan de réseau).
  const chooseAttack = (id) => {
    const selected = traffic.attacks.find((a) => a.id === id);
    const needs = selected?.needs;
    const options = attackTargets(topology, needs).map((t) => t.value);
    setAttackId(id);
    setAttackParams(defaultsOf(selected));
    setTarget((prev) => (options.includes(prev) ? prev : needs === 'subnet' ? options[0] ?? '' : serverIp));
  };

  const startBenign = () =>
    act(() => Promise.all([...emitters].map((id) =>
      traffic.startBenign(id, profile, benignTargets(topology, id), 'toutes les machines', [...kinds]))));

  return (
    <div className="panel-grid" aria-label="Simulation">
      {error && <div className="traffic-error panel-grid__full" role="alert">{error}</div>}

      <section className="card">
        <header className="card__head">
          <h3 className="card__title">Trafic bénin</h3>
          {benignOn && <span className="badge badge--live">Actif</span>}
        </header>

        <div className="traffic-field">
          <span className="field__label">Types</span>
          <div className="check-row">
            {BENIGN_KINDS.map((k) => (
              <label key={k.id} className="check">
                <input type="checkbox" checked={kinds.has(k.id)} onChange={() => setKinds((prev) => toggled(prev, k.id))} />
                <span>{k.label}</span>
              </label>
            ))}
          </div>
        </div>

        <div className="traffic-field">
          <span className="field__label">Émetteurs</span>
          <div className="check-row">
            {pcs.map((pc) => (
              <label key={pc.id} className="check">
                <input type="checkbox" checked={emitters.has(pc.id)} onChange={() => setEmitters((prev) => toggled(prev, pc.id))} />
                <span>{pc.name}</span>
              </label>
            ))}
          </div>
        </div>

        <label className="field field--compact">
          <span className="field__label">Fréquence</span>
          <select className="field__input" value={profile} onChange={(e) => setProfile(e.target.value)}>
            {traffic.profiles.map((p) => (
              <option key={p.id} value={p.id}>{p.label}</option>
            ))}
          </select>
        </label>

        <div className="traffic-actions">
          {benignOn ? (
            <button type="button" className="btn" onClick={() => act(() => traffic.stopBenign())} disabled={busy}>
              <StopIcon />Arrêter
            </button>
          ) : (
            <button type="button" className="btn btn--primary" onClick={startBenign}
              disabled={busy || emitters.size === 0 || kinds.size === 0}>
              <PlayIcon />Démarrer
            </button>
          )}
        </div>

        {benignOn && (
          <ul className="traffic-list">
            {traffic.benign.map((agent) => (
              <li key={agent.node} className="traffic-list__row">
                <span className="status-dot status-dot--on" />
                <span className="traffic-list__name">{nameOf(agent.node)}<span className="muted"> → {agent.dest}</span></span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="card">
        <header className="card__head">
          <h3 className="card__title">Attaque</h3>
        </header>

        <div className="form-grid">
          <label className="field field--compact">
            <span className="field__label">Source</span>
            <select className="field__input" value={source} onChange={(e) => setSource(e.target.value)}>
              <option value="" disabled>Choisir…</option>
              {sources.map((s) => (
                <option key={s.id} value={s.id}>{s.name}</option>
              ))}
            </select>
          </label>

          <label className="field field--compact">
            <span className="field__label">Attaque</span>
            <select className="field__input" value={attackId} onChange={(e) => chooseAttack(e.target.value)}>
              <option value="" disabled>Choisir…</option>
              {traffic.attacks.map((a) => (
                <option key={a.id} value={a.id}>{a.name}</option>
              ))}
            </select>
          </label>

          <label className="field field--compact">
            <span className="field__label">Cible{attack?.needs === 'subnet' ? ' (sous-réseau)' : ''}</span>
            <select className="field__input" value={target} onChange={(e) => setTarget(e.target.value)} disabled={!attack}>
              <option value="" disabled>Choisir…</option>
              {attack && attackTargets(topology, attack.needs).map((t) => (
                <option key={t.value} value={t.value}>{t.label}</option>
              ))}
            </select>
          </label>

          <label className="field field--compact">
            <span className="field__label">
              Vitesse{attack?.usesSpeed === false ? ' (non utilisée)' : ''}
            </span>
            <select className="field__input" value={speed} onChange={(e) => setSpeed(e.target.value)}
              disabled={attack?.usesSpeed === false}>
              {traffic.speeds.map((s) => (
                <option key={s.id} value={s.id}>{s.label}</option>
              ))}
            </select>
          </label>
        </div>
        {attack && <p className="field__hint">{attack.description}</p>}

        {attack?.params?.length > 0 && (
          <div className="attack-params">
            <div className="attack-params__head">
              <span className="field__label">Paramètres de l'attaque</span>
              <button type="button" className="btn btn--ghost btn--xs" onClick={() => setAttackParams(defaultsOf(attack))}>
                Réinitialiser
              </button>
            </div>
            <div className="attack-params__grid">
              {attack.params.map((p) => {
                const value = attackParams[p.id] ?? p.default;
                return (
                  <label key={p.id} className="field field--compact">
                    <span className="field__label">{p.label}</span>
                    {p.type === 'select' ? (
                      <select className="field__input" value={value}
                        onChange={(e) => setAttackParams((prev) => ({ ...prev, [p.id]: e.target.value }))}>
                        {p.options.map((opt) => <option key={opt} value={opt}>{opt}</option>)}
                      </select>
                    ) : (
                      <input className="field__input" type="number" min={p.min} max={p.max} step={p.step ?? 1}
                        value={value}
                        onChange={(e) => setAttackParams((prev) => ({
                          ...prev,
                          [p.id]: e.target.value === '' ? '' : Number(e.target.value),
                        }))} />
                    )}
                  </label>
                );
              })}
            </div>
          </div>
        )}

        <div className="traffic-actions">
          <button type="button" className="btn btn--danger"
            onClick={() => act(() => traffic.runScenario(source, attackId, target, speed, attackParams))}
            disabled={busy || !source || !attackId || !target}>
            <TargetIcon />Lancer
          </button>
        </div>
      </section>

      <section className="card panel-grid__full">
        <header className="card__head">
          <h3 className="card__title">Journal des attaques</h3>
          {traffic.scenarios.length > 0 && (
            <button type="button" className="btn btn--clear btn--xs" onClick={() => act(() => traffic.clearScenarios())} disabled={busy}>
              <EraseIcon />Effacer les terminées
            </button>
          )}
        </header>

        {traffic.scenarios.length === 0 ? (
          <p className="empty">Aucune attaque lancée.</p>
        ) : (
          <ul className="scenario-list">
            {traffic.scenarios.map((s) => {
              const status = STATUS[s.status] ?? { label: s.status, className: '' };
              return (
                <li key={s.id} className="scenario">
                  <div className="scenario__line">
                    <span className={`badge ${status.className}`}>{status.label}</span>
                    <span className="scenario__name">{s.name}</span>
                    <span className="scenario__meta">
                      {nameOf(s.source)} → {s.target} · {s.speed?.toLowerCase()}
                      {s.durationSec != null && ` · ${s.durationSec.toLocaleString('fr-FR')} s`}
                    </span>
                    {s.status === 'running' && (
                      <button type="button" className="btn btn--xs scenario__stop" onClick={() => act(() => traffic.stopScenarios(s.id))} disabled={busy}>
                        <StopIcon />Arrêter
                      </button>
                    )}
                  </div>
                  {s.result && (
                    <div className={`scenario__result scenario__result--${s.result.ok ? 'ok' : 'fail'}`}
                      title="Résultat de l'attaque, indépendant de la détection">
                      {s.result.text}
                    </div>
                  )}
                  {s.command && <code className="scenario__cmd">{s.command}</code>}
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
