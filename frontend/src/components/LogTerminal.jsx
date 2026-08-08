import { useEffect, useMemo, useRef, useState } from 'react'

// Live, auto-scrolling audit stream. A channel filter lets a manager watch the
// high-level "ops" narrative or the raw technical tool activity.
const FILTERS = [
  { k: 'all', label: 'ALL' },
  { k: 'ops', label: 'OPS' },
  { k: 'tech', label: 'TECH' },
]

export default function LogTerminal({ run, active }) {
  const [filter, setFilter] = useState('all')
  const [stick, setStick] = useState(true)
  const boxRef = useRef(null)
  const logs = run?.logs || []

  const shown = useMemo(
    () => (filter === 'all' ? logs : logs.filter((l) => l.channel === filter)),
    [logs, filter],
  )

  useEffect(() => {
    if (stick && boxRef.current) boxRef.current.scrollTop = boxRef.current.scrollHeight
  }, [shown, stick])

  function onScroll() {
    const el = boxRef.current
    if (!el) return
    setStick(el.scrollHeight - el.scrollTop - el.clientHeight < 40)
  }

  return (
    <div className="panel terminal">
      <div className="panel-h term-h">
        <span>▸ LIVE FEED {active && <i className="pulse" />}</span>
        <span className="term-filters">
          {FILTERS.map((x) => (
            <button
              key={x.k}
              className={filter === x.k ? 'chip on' : 'chip'}
              onClick={() => setFilter(x.k)}
            >
              {x.label}
            </button>
          ))}
        </span>
      </div>
      <div className="term-body" ref={boxRef} onScroll={onScroll}>
        {shown.length === 0 && (
          <div className="term-empty">
            {active ? 'awaiting telemetry…' : 'no engagement yet — acquire a target and launch.'}
          </div>
        )}
        {shown.map((l) => (
          <div key={l.seq} className={`line lv-${l.level} ch-${l.channel}`}>
            <span className="ts">{l.ts}</span>
            <span className={`badge b-${l.level}`}>{l.channel === 'ops' ? 'OPS' : 'TEC'}</span>
            <span className="msg">{l.message}</span>
          </div>
        ))}
        {active && <div className="line cursor-line"><span className="cursor">█</span></div>}
      </div>
    </div>
  )
}
