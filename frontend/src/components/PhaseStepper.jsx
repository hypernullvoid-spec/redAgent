// Kill-chain-style phase progress: recon → scan → correlate → report.
const PHASES = [
  { k: 'recon', label: 'RECON', hint: 'map assets & services' },
  { k: 'scan', label: 'SCAN', hint: 'detect vulnerabilities' },
  { k: 'probe', label: 'AI-AGENT', hint: 'LLM hunts + runs gated tools' },
  { k: 'report', label: 'REPORT', hint: 'brief & findings' },
]
const ORDER = ['init', 'recon', 'scan', 'probe', 'correlate', 'report', 'done']

export default function PhaseStepper({ status, phase }) {
  const idx = ORDER.indexOf(phase || 'init')
  const done = status === 'complete'
  return (
    <div className="panel stepper">
      <div className="panel-h">▸ ENGAGEMENT PIPELINE</div>
      <ol className="steps">
        {PHASES.map((p) => {
          const pIdx = ORDER.indexOf(p.k)
          const state = done || pIdx < idx ? 'done' : pIdx === idx ? 'active' : 'todo'
          return (
            <li key={p.k} className={`step ${state}`}>
              <span className="step-marker">{state === 'done' ? '✔' : state === 'active' ? '▸' : '·'}</span>
              <span className="step-label">{p.label}</span>
              <span className="step-hint">{p.hint}</span>
            </li>
          )
        })}
      </ol>
    </div>
  )
}
