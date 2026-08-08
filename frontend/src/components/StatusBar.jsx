// Top status strip: engine / docker / LLM LEDs + current target + run status.
function Led({ on, label, detail }) {
  return (
    <span className={`led ${on ? 'led-on' : 'led-off'}`} title={detail || ''}>
      <i className="dot" />{label}
    </span>
  )
}

export default function StatusBar({ health, run }) {
  const llm = health?.llm || {}
  return (
    <div className="statusbar">
      <Led on={!!health?.ok} label="ENGINE" detail="safeguard core" />
      <Led on={!!health?.docker} label="SANDBOX" detail="docker tool runners" />
      <Led
        on={!!llm.configured}
        label={llm.configured ? `LLM:${llm.model}` : 'LLM:offline'}
        detail="sovereign inference endpoint"
      />
      <span className="spacer" />
      {run?.target_host && (
        <span className="target-chip">
          TARGET&nbsp;<b>{run.target_host}</b>
          {run.target_ip ? <span className="muted">&nbsp;[{run.target_ip}]</span> : null}
        </span>
      )}
      <span className={`run-status s-${run?.status || 'idle'}`}>
        {(run?.status || 'idle').toUpperCase()}
      </span>
    </div>
  )
}
