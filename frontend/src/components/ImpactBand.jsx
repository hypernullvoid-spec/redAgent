import { fmtDuration, SEV_RANK } from '../lib/insights.js'
import { useCountUp } from '../lib/useCountUp.js'

// The headline metrics row. The hero tile is "found by AI that scanners missed"
// — the single number that sells the product.
function Kpi({ value, label, sub, tone, hero }) {
  const n = useCountUp(typeof value === 'number' ? value : 0)
  const shown = typeof value === 'number' ? n : value
  return (
    <div className={`kpi ${tone ? 'k-' + tone : ''} ${hero ? 'k-hero' : ''}`}>
      <div className="kpi-n">{shown}</div>
      <div className="kpi-l">{label}</div>
      {sub && <div className="kpi-sub">{sub}</div>}
    </div>
  )
}

function topSeverity(sev) {
  const order = ['critical', 'high', 'medium', 'low', 'info']
  for (const s of order) if (sev[s]) return s
  return 'info'
}

export default function ImpactBand({ insights, running }) {
  if (!insights) return null
  const { total, ai, aiHigh, scanner, assets, severity, toolRuns, durationSec } = insights
  const top = topSeverity(severity)

  return (
    <div className="impact">
      <Kpi
        value={ai.length}
        label="found by AI, missed by scanners"
        sub={aiHigh.length ? `${aiHigh.length} high-severity` : 'agentic reasoning'}
        tone="ai"
        hero
      />
      <Kpi value={total} label="total findings" sub={`${scanner.length} scanner · ${ai.length} agent`} />
      <Kpi
        value={total ? top.toUpperCase() : '—'}
        label="highest severity"
        tone={SEV_RANK[top] >= 3 ? 'hot' : null}
        sub={severity[top] ? `${severity[top]} of them` : ''}
      />
      <Kpi value={assets} label="assets in scope" />
      <Kpi value={toolRuns.length} label="tools the agent chose" sub="autonomous decisions" tone="ai" />
      <Kpi value={running ? '…' : fmtDuration(durationSec)} label="engagement time" sub="hands-off" />
    </div>
  )
}
