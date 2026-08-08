// Pitch-grade insight computation: split findings into deterministic-scanner vs.
// AI-agent, surface the "AI found what scanners missed" delta, and extract the
// agent's autonomous decisions from the log stream.

const AI_TOOLS = new Set(['web_probe', 'dalfox', 'sqlmap', 'reasoning-probe'])
export const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }

export function isAIFinding(f) {
  const src = f.sources || []
  return src.some((s) => AI_TOOLS.has(s))
}

export function findingTool(f) {
  return (f.sources && f.sources[0]) || 'scanner'
}

export function computeInsights(run) {
  const report = run?.report
  if (!report) return null
  const findings = report.findings || []
  const ai = findings.filter(isAIFinding)
  const scanner = findings.filter((f) => !isAIFinding(f))
  const highOf = (list) => list.filter((f) => (SEV_RANK[f.severity] ?? 0) >= 3)

  const validations = report.validations || []
  const confirmations = validations.filter((v) => v.result === 'confirmed')

  const logs = run.logs || []
  const decisions = logs.filter(
    (l) => l.message.startsWith('AI decision → run') || l.action === 'probe.reason',
  )
  const toolRuns = logs.filter((l) => l.message.startsWith('AI decision → run'))

  let durationSec = null
  if (run.started_at && run.finished_at) {
    durationSec = Math.max(0, (new Date(run.finished_at) - new Date(run.started_at)) / 1000)
  }

  return {
    total: findings.length,
    ai,
    scanner,
    aiHigh: highOf(ai),
    scannerHigh: highOf(scanner),
    confirmations,
    decisions,
    toolRuns,
    topRisk: report.posture?.top_risk || 0,
    assets: report.posture?.assets || 0,
    severity: report.posture?.severity_counts || {},
    attackCoverage: report.attack_coverage_pct || 0,
    durationSec,
  }
}

export function fmtDuration(sec) {
  if (sec == null) return '—'
  const m = Math.floor(sec / 60)
  const s = Math.round(sec % 60)
  return m ? `${m}m ${s}s` : `${s}s`
}
