// Idle-state hero shown in the main column before a run: the "how it works"
// story every investor should grasp in five seconds, plus the differentiator.
const STEPS = [
  {
    n: '01',
    title: 'Deterministic scanners',
    body: 'Battle-tested tools (nmap, nuclei, nikto, sslyze…) sweep the surface in hardened sandboxes. Fast, repeatable, zero AI.',
    tag: 'PHASE 1',
  },
  {
    n: '02',
    title: 'AI agent reasons over the results',
    body: 'The LLM reads every finding, learns what was already covered, and hunts the classes scanners can’t: logic, auth, IDOR, injection — no redundant work.',
    tag: 'PHASE 2',
    hot: true,
  },
  {
    n: '03',
    title: 'Agent picks & runs gated tools',
    body: 'It decides to confirm with sqlmap / dalfox on specific parameters — each choice validated, approved, sandboxed, and audited before it runs.',
    tag: 'PHASE 2',
    hot: true,
  },
]

export default function Hero() {
  return (
    <div className="hero">
      <div className="hero-head">
        <span className="hero-kicker">▸ HOW THE ENGINE WORKS</span>
        <h2 className="hero-h">
          Scanners find the <span className="dim">known</span>. The agent finds the{' '}
          <span className="hot">unknown</span>.
        </h2>
      </div>
      <div className="hero-steps">
        {STEPS.map((s) => (
          <div className={`hero-step ${s.hot ? 'hot' : ''}`} key={s.n}>
            <div className="hero-step-top">
              <span className="hero-n">{s.n}</span>
              <span className="hero-tag">{s.tag}</span>
            </div>
            <div className="hero-title">{s.title}</div>
            <div className="hero-body">{s.body}</div>
          </div>
        ))}
      </div>
      <div className="hero-cta">
        <span className="blink">▮</span> Acquire a target on the left and{' '}
        <b>LAUNCH ENGAGEMENT</b> to see the two phases run live.
      </div>
    </div>
  )
}
