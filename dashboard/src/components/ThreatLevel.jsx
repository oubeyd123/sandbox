// How bad the behaviour seen was: four steps from soft to critical. host/threat.py decides.
export default function ThreatLevel({ threat, big }) {
  if (!threat) return <span className="muted">–</span>;
  const { level, label, why } = threat;
  if (!level) return <span className="muted" title={why}>{label}</span>;
  return (
    <span className={`threat level-${level} ${big ? "big" : ""}`} title={why}>
      <span className="threat-bar" aria-hidden="true">{[1, 2, 3, 4].map((n) => <i key={n} className={n <= level ? "on" : ""} />)}</span>
      {label}{big && <span className="muted small"> {level} of 4</span>}
    </span>
  );
}
