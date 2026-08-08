import { isAIFinding } from '../lib/insights.js'

// Manager-facing view: plain-language posture, severity tiles, the AI/template
// executive brief, and the top issues described in business terms (no jargon).
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info']
const SEV_LABEL = {
  critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Informational',
}
// Plain-English business explanations for common finding types.
const PLAIN = [
  [/expired|revoked|certificate/i, 'The website’s security certificate is not fully trustworthy, which can trigger browser warnings and erode customer trust.'],
  [/tls|cipher|ssl/i, 'The encryption protecting traffic to the site is outdated or weak and should be modernized.'],
  [/security headers/i, 'The site is missing standard browser protections that help defend visitors against common web attacks.'],
  [/cookie/i, 'Session cookies are not fully protected, which can make user sessions easier to hijack.'],
  [/swagger|api/i, 'Technical API documentation is publicly exposed, handing attackers a map of the system.'],
  [/waf|apache|detect|version/i, 'The system reveals technical details about itself that help an attacker plan.'],
  [/sql|xss|injection|rce/i, 'A potential way to manipulate or execute code on the application was flagged and should be investigated urgently.'],
]

function plain(title) {
  for (const [re, txt] of PLAIN) if (re.test(title)) return txt
  return 'A security weakness that should be reviewed by the technical team.'
}

function riskBand(topRisk, counts) {
  if ((counts.critical || 0) + (counts.high || 0) > 0 || topRisk >= 60) return { k: 'high', label: 'ELEVATED' }
  if (topRisk >= 25 || (counts.medium || 0) > 0) return { k: 'med', label: 'MODERATE' }
  return { k: 'low', label: 'LOW' }
}

export default function ExecutiveBrief({ run }) {
  const report = run.report
  const p = report.posture
  const counts = p.severity_counts || {}
  const brief = run.brief || {}
  const band = riskBand(p.top_risk || 0, counts)

  // Top issues: worst severity first, de-duplicated by title.
  const seen = new Set()
  const top = [...report.findings]
    .sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity))
    .filter((f) => (seen.has(f.title) ? false : seen.add(f.title)))
    .slice(0, 5)

  const aiFindings = report.findings.filter(isAIFinding)
  const scannerFindings = report.findings.filter((f) => !isAIFinding(f))
  const aiHigh = aiFindings.filter((f) => ['high', 'critical'].includes(f.severity)).length
  const denom = Math.max(1, report.findings.length)
  const aiPct = Math.round((aiFindings.length / denom) * 100)

  return (
    <div className="brief">
      <div className="brief-top">
        <div className={`gauge g-${band.k}`}>
          <div className="gauge-band">{band.label}</div>
          <div className="gauge-sub">overall risk</div>
        </div>
        <div className="tiles">
          <Tile n={p.assets} label="assets in scope" />
          <Tile n={p.findings} label="findings" accent />
          {SEV_ORDER.filter((s) => counts[s]).map((s) => (
            <Tile key={s} n={counts[s]} label={SEV_LABEL[s]} sev={s} />
          ))}
        </div>
      </div>

      <div className="panel compare">
        <div className="panel-h">▸ DETERMINISTIC SCANNERS vs. AI AGENT</div>
        <div className="cmp-body">
          <div className="cmp-col">
            <div className="cmp-h">PHASE 1 · SCANNERS</div>
            <div className="cmp-n">{scannerFindings.length}</div>
            <div className="cmp-d">known signatures, misconfig, TLS, headers</div>
          </div>
          <div className="cmp-arrow">→</div>
          <div className="cmp-col hot">
            <div className="cmp-h">PHASE 2 · AI AGENT</div>
            <div className="cmp-n">+{aiFindings.length}</div>
            <div className="cmp-d">
              {aiHigh > 0
                ? `${aiHigh} high-severity the scanners missed`
                : 'logic / auth / injection the scanners missed'}
            </div>
          </div>
        </div>
        <div className="cmp-bar">
          <span className="cmp-bar-scan" style={{ width: `${100 - aiPct}%` }} />
          <span className="cmp-bar-ai" style={{ width: `${aiPct}%` }} />
        </div>
        <div className="cmp-note">
          {aiFindings.length > 0
            ? `The AI agent contributed ${aiPct}% of findings — the ones a signature scanner cannot see.`
            : 'Enable the AI agent (or warm the model) to surface logic/auth/injection gaps scanners miss.'}
        </div>
      </div>

      <div className="panel brief-card">
        <div className="panel-h">
          ▸ EXECUTIVE BRIEF
          <span className="brief-src">{brief.source === 'llm' ? `AI · ${brief.model || ''}` : 'summary'}</span>
        </div>
        <p className="brief-text">{brief.text || 'No summary available.'}</p>
        {brief.error && <p className="brief-note">note: AI endpoint unavailable ({brief.error}); showing a standard summary.</p>}
      </div>

      <div className="panel brief-card">
        <div className="panel-h">▸ WHAT WE FOUND, IN PLAIN TERMS</div>
        {top.length === 0 ? (
          <p className="brief-text">No notable issues were identified in this scan.</p>
        ) : (
          <ul className="plain-list">
            {top.map((f) => (
              <li key={f.id}>
                <span className={`sev-dot s-${f.severity}`} />
                <b>{f.title}</b>
                <div className="plain-why">{plain(f.title)}</div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}

function Tile({ n, label, sev, accent }) {
  return (
    <div className={`tile ${accent ? 'accent' : ''} ${sev ? 's-' + sev : ''}`}>
      <div className="tile-n">{n ?? 0}</div>
      <div className="tile-l">{label}</div>
    </div>
  )
}
