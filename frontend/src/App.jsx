import { useEffect, useMemo, useRef, useState } from 'react'
import { api } from './api.js'
import { computeInsights } from './lib/insights.js'
import Banner from './components/Banner.jsx'
import ValueProp from './components/ValueProp.jsx'
import StatusBar from './components/StatusBar.jsx'
import TargetForm from './components/TargetForm.jsx'
import PhaseStepper from './components/PhaseStepper.jsx'
import Hero from './components/Hero.jsx'
import ImpactBand from './components/ImpactBand.jsx'
import LogTerminal from './components/LogTerminal.jsx'
import AgentActivity from './components/AgentActivity.jsx'
import ExecutiveBrief from './components/ExecutiveBrief.jsx'
import AttackSurface from './components/AttackSurface.jsx'

const ACTIVE = new Set(['queued', 'running'])

export default function App() {
  const [health, setHealth] = useState(null)
  const [run, setRun] = useState(null)
  const [runId, setRunId] = useState(null)
  const [launching, setLaunching] = useState(false)
  const [error, setError] = useState(null)
  const [tab, setTab] = useState('feed')
  const pollRef = useRef(null)

  useEffect(() => {
    api.health().then(setHealth).catch(() => setHealth({ ok: false }))
  }, [])

  useEffect(() => {
    if (!runId) return
    let stop = false
    const tick = async () => {
      try {
        const snap = await api.get(runId)
        if (stop) return
        setRun(snap)
        if (ACTIVE.has(snap.status)) {
          pollRef.current = setTimeout(tick, 800)
        } else if (snap.report) {
          setTab('brief')
        }
      } catch (e) {
        if (!stop) setError(e.message)
      }
    }
    tick()
    return () => { stop = true; clearTimeout(pollRef.current) }
  }, [runId])

  async function launch(params) {
    setError(null)
    setLaunching(true)
    setRun(null)
    setTab('feed')
    try {
      const { id } = await api.start(params)
      setRunId(id)
    } catch (e) {
      setError(e.message)
    } finally {
      setLaunching(false)
    }
  }

  const status = run?.status ?? 'idle'
  const active = ACTIVE.has(status)
  const report = run?.report
  const hasResults = status === 'complete' && report
  const insights = useMemo(() => computeInsights(run), [run])

  return (
    <div className="app">
      <div className="scanlines" aria-hidden="true" />
      <header className="masthead">
        <div className="masthead-top">
          <Banner />
          <ValueProp />
        </div>
        <StatusBar health={health} run={run} />
      </header>

      <main className="grid">
        <aside className="col-left">
          <TargetForm onLaunch={launch} busy={active || launching} health={health} />
          <PhaseStepper status={status} phase={run?.phase} />
          {error && <div className="panel error-panel">! {error}</div>}
        </aside>

        <section className="col-main">
          {!run ? (
            <Hero />
          ) : (
            <>
              <ImpactBand insights={insights} running={active} />
              <nav className="tabs">
                <button className={tab === 'feed' ? 'tab on' : 'tab'} onClick={() => setTab('feed')}>
                  ▸ LIVE FEED
                </button>
                <button
                  className={tab === 'agent' ? 'tab on ai' : 'tab ai'}
                  onClick={() => setTab('agent')}
                  disabled={!hasResults}
                >
                  ◆ AI AGENT {hasResults && insights ? `(${insights.ai.length})` : ''}
                </button>
                <button
                  className={tab === 'brief' ? 'tab on' : 'tab'}
                  onClick={() => setTab('brief')}
                  disabled={!hasResults}
                >
                  ▸ EXEC BRIEF
                </button>
                <button
                  className={tab === 'attack' ? 'tab on' : 'tab'}
                  onClick={() => setTab('attack')}
                  disabled={!hasResults}
                >
                  ▸ ATTACK SURFACE {hasResults ? `(${report.findings.length})` : ''}
                </button>
              </nav>

              {tab === 'feed' && <LogTerminal run={run} active={active} />}
              {tab === 'agent' && hasResults && <AgentActivity run={run} insights={insights} />}
              {tab === 'brief' && hasResults && <ExecutiveBrief run={run} />}
              {tab === 'attack' && hasResults && <AttackSurface report={report} />}
            </>
          )}
        </section>
      </main>

      <footer className="footer">
        <span>RedBlueAI // SAFEGUARD</span>
        <span className="muted">authorized · non-destructive · fail-closed · every action audited</span>
      </footer>
    </div>
  )
}
