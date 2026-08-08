import { isAIFinding } from '../lib/insights.js'

// Technical view: the full findings table (severity, ATT&CK, asset, tool,
// detection verdict, risk) plus candidate attack paths. AI-discovered findings
// are badged so the agentic wins stand out.
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info']

export default function AttackSurface({ report }) {
  const findings = [...report.findings].sort(
    (a, b) =>
      // AI-discovered findings first, then by severity, then risk.
      (isAIFinding(b) - isAIFinding(a)) ||
      SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) ||
      (b.risk || 0) - (a.risk || 0),
  )
  const aiCount = findings.filter(isAIFinding).length
  const paths = report.attack_paths || []

  return (
    <div className="attack">
      <div className="panel">
        <div className="panel-h">
          ▸ FINDINGS · {findings.length}
          {aiCount > 0 && <span className="hdr-badge">{aiCount} AI-DISCOVERED</span>}
        </div>
        <div className="table-wrap">
          <table className="ftable">
            <thead>
              <tr>
                <th>ORIGIN</th><th>SEV</th><th>RISK</th><th>FINDING</th><th>ASSET</th>
                <th>ATT&CK</th><th>DETECTION</th><th>TOOL</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => {
                const ai = isAIFinding(f)
                return (
                  <tr key={f.id} className={ai ? 'ai-row' : ''}>
                    <td>
                      <span className={`origin ${ai ? 'o-ai' : 'o-scan'}`}>
                        {ai ? '◆ AI' : 'SCAN'}
                      </span>
                    </td>
                    <td><span className={`pill s-${f.severity}`}>{f.severity.toUpperCase()}</span></td>
                    <td className="num">{(f.risk || 0).toFixed(0)}</td>
                    <td className="ft-title">{f.title}</td>
                    <td className="mono">{f.asset}</td>
                    <td className="mono att">{(f.techniques || []).join(', ') || '—'}</td>
                    <td>
                      <span className={`det d-${(f.detection || 'unknown').toLowerCase()}`}>
                        {f.detection || 'UNKNOWN'}
                      </span>
                    </td>
                    <td className="mono muted">{(f.sources || []).join(', ')}</td>
                  </tr>
                )
              })}
              {findings.length === 0 && (
                <tr><td colSpan="8" className="muted">no findings</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <div className="panel-h">▸ CANDIDATE ATTACK PATHS · {paths.length}</div>
        {paths.length === 0 ? (
          <p className="muted pad">No multi-step paths correlated.</p>
        ) : (
          <ul className="paths">
            {paths.map((p, i) => (
              <li key={i}>
                <span className="path-host mono">{p.target || p.asset || `path ${i + 1}`}</span>
                {typeof p.risk === 'number' && <span className="path-risk">risk {p.risk}</span>}
                <span className="path-chain mono">
                  {(p.steps || p.chain || [])
                    .map((s) => (typeof s === 'string' ? s : s.technique || s.id || '?'))
                    .join('  →  ') || '—'}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="panel meta">
        <div className="panel-h">▸ ENGAGEMENT INTEGRITY</div>
        <div className="meta-row">
          <span>ATT&CK coverage</span><b>{report.attack_coverage_pct ?? 0}%</b>
        </div>
        <div className="meta-row">
          <span>Numeric claims grounded</span>
          <b className={report.numeric_verification?.ok ? 'ok' : 'bad'}>
            {report.numeric_verification?.ok ? 'VERIFIED' : 'UNVERIFIED'}
          </b>
        </div>
        <div className="meta-row">
          <span>Detection coverage</span>
          <b>{report.detection_coverage?.coverage_pct ?? 0}%</b>
        </div>
      </div>
    </div>
  )
}
