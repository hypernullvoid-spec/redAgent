// Investor-facing value proposition + trust ribbon. Sits under the wordmark so
// anyone landing on the console understands what it is and why it's safe.
const PILLARS = [
  { k: 'AI', label: 'Autonomous AI agent', hint: 'reasons over scan results and acts' },
  { k: '∆', label: 'Finds what scanners miss', hint: 'logic / auth / IDOR / injection' },
  { k: '⛨', label: 'Non-destructive & audited', hint: 'safe to run on production' },
]
const TRUST = [
  'Non-destructive profile',
  'Fail-closed scope',
  'Human-in-the-loop',
  'Hash-chained audit',
  'MITRE ATT&CK mapped',
]

export default function ValueProp() {
  return (
    <div className="valueprop">
      <p className="vp-tagline">
        Autonomous AI red-team that finds the vulnerabilities scanners miss —
        <span className="vp-em"> safely, and fully audited.</span>
      </p>
      <div className="vp-pillars">
        {PILLARS.map((p) => (
          <div className="vp-pill" key={p.label}>
            <span className="vp-glyph">{p.k}</span>
            <span className="vp-pill-body">
              <b>{p.label}</b>
              <i>{p.hint}</i>
            </span>
          </div>
        ))}
      </div>
      <div className="vp-trust">
        {TRUST.map((t) => (
          <span className="trust-chip" key={t}>✓ {t}</span>
        ))}
      </div>
    </div>
  )
}
