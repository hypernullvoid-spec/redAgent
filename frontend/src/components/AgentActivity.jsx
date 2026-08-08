// The autonomy showcase: what the AI agent *decided* and *found* on its own —
// the core differentiator, told as a narrative an investor can follow.
function agentNarrative(logs) {
  return logs.filter(
    (l) =>
      l.channel === 'ops' &&
      (l.level === 'plan' ||
        /(^AI |AGENT|agent |reasoning-probe|gated-tool)/.test(l.message)),
  )
}

export default function AgentActivity({ run, insights }) {
  const logs = run?.logs || []
  const narrative = agentNarrative(logs)
  const ai = insights?.ai || []
  const confirmations = insights?.confirmations || []
  const toolRuns = insights?.toolRuns || []

  return (
    <div className="agent">
      <div className="agent-hd">
        <div>
          <div className="agent-kicker">▸ AI AGENT — AUTONOMOUS REASONING &amp; TOOL USE</div>
          <div className="agent-sum">
            The agent made <b>{toolRuns.length}</b> tool decision(s) and surfaced{' '}
            <b className="hot">{ai.length}</b> vulnerabilit{ai.length === 1 ? 'y' : 'ies'} the
            deterministic scanners did not.
          </div>
        </div>
      </div>

      <div className="agent-grid">
        <div className="panel agent-feed">
          <div className="panel-h">▸ AGENT REASONING &amp; DECISIONS</div>
          <div className="agent-feed-body">
            {narrative.length === 0 && (
              <div className="muted pad">
                No agent activity yet — enable the AI agent and launch a run.
              </div>
            )}
            {narrative.map((l) => {
              const decision = l.message.startsWith('AI decision → run')
              return (
                <div key={l.seq} className={`aline ${decision ? 'decision' : ''}`}>
                  <span className="ts">{l.ts}</span>
                  <span className="adot" />
                  <span className="amsg">{l.message}</span>
                </div>
              )
            })}
          </div>
        </div>

        <div className="agent-side">
          <div className="panel">
            <div className="panel-h">▸ AI-DISCOVERED VULNERABILITIES</div>
            {ai.length === 0 ? (
              <p className="muted pad">None yet.</p>
            ) : (
              <ul className="ai-find">
                {ai.map((f) => (
                  <li key={f.id}>
                    <span className={`pill s-${f.severity}`}>{f.severity.toUpperCase()}</span>
                    <span className="ai-find-t">{f.title}</span>
                    <span className="ai-find-src">{(f.sources || []).join(', ')}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="panel">
            <div className="panel-h">▸ GATED-TOOL CONFIRMATIONS</div>
            {confirmations.length === 0 ? (
              <p className="muted pad">The agent ran no gated confirmations in this engagement.</p>
            ) : (
              <ul className="ai-find">
                {confirmations.map((v, i) => (
                  <li key={i}>
                    <span className="pill s-high">{(v.tool || '').toUpperCase()}</span>
                    <span className="ai-find-t">{v.method || v.technique}</span>
                    <span className="ai-find-src ok">CONFIRMED</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
