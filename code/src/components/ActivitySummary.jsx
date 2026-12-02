/**
 * Résumé de ce qui tourne sur le réseau, affiché sous la vignette du schéma :
 * trafic bénin, attaques en cours, détection. Visible quel que soit l'onglet.
 */
export default function ActivitySummary({ traffic, detection, topology }) {
  const nameOf = (id) => topology.nodes.find((n) => n.id === id)?.name ?? id;
  const attacks = traffic.scenarios.filter((s) => s.status === 'running');
  const { stats } = detection;

  const rows = [
    {
      label: 'Trafic bénin',
      on: traffic.benign.length > 0,
      value: traffic.benign.length > 0 ? traffic.benign.map((a) => nameOf(a.node)).join(', ') : 'Arrêté',
    },
    {
      label: 'Attaques',
      on: attacks.length > 0,
      value: attacks.length > 0 ? attacks.map((s) => s.name).join(', ') : 'Aucune en cours',
    },
    {
      label: 'Détection',
      on: detection.running,
      value: detection.running ? detection.model?.name : 'Arrêtée',
    },
  ];

  return (
    <dl className="activity">
      {rows.map((r) => (
        <div key={r.label} className="activity__row">
          <dt><span className={`status-dot${r.on ? ' status-dot--on' : ''}`} />{r.label}</dt>
          <dd>{r.value}</dd>
        </div>
      ))}
      {stats && (
        <div className="activity__stats">
          <span><strong>{stats.alerts}</strong> détectés</span>
          <span><strong>{stats.false_alarms ?? 0}</strong> fausses alertes</span>
          <span><strong>{stats.missed}</strong> manqués</span>
        </div>
      )}
    </dl>
  );
}
