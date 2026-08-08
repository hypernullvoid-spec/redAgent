import { useState } from 'react'

// "Target acquisition" — collects the engagement inputs (the ROE) the backend
// needs. Authorization attestation is required and enforced server-side.
const MODES = [
  { v: 'black_box', label: 'BLACK-BOX (external, no creds)' },
  { v: 'gray_box', label: 'GRAY-BOX (read-only creds)' },
  { v: 'white_box', label: 'WHITE-BOX (source / IaC)' },
]
const PROFILES = [
  { v: 'quick', label: 'QUICK — surface + TLS + headers' },
  { v: 'standard', label: 'STANDARD — + CVE / default-login' },
  { v: 'thorough', label: 'THOROUGH — + injection templates (slower)' },
]

export default function TargetForm({ onLaunch, busy, health }) {
  const [f, setF] = useState({
    target: '',
    name: '',
    owner: '',
    authorization: '',
    mode: 'black_box',
    scan_profile: 'standard',
    authorize_ip: true,
    ai_probe: true,
    ai_summary: true,
  })
  const set = (k) => (e) =>
    setF({ ...f, [k]: e.target.type === 'checkbox' ? e.target.checked : e.target.value })

  const canLaunch = f.target.trim() && f.authorization.trim() && !busy

  function submit(e) {
    e.preventDefault()
    if (canLaunch) onLaunch(f)
  }

  return (
    <form className="panel form" onSubmit={submit}>
      <div className="panel-h">▸ TARGET ACQUISITION</div>

      <label className="field">
        <span>TARGET <em>host / IP / URL</em></span>
        <input
          className="in"
          placeholder="demo.testfire.net"
          value={f.target}
          onChange={set('target')}
          spellCheck="false"
          autoFocus
        />
      </label>

      <label className="field">
        <span>ENGAGEMENT NAME <em>optional</em></span>
        <input className="in" placeholder="Q3 external assessment" value={f.name} onChange={set('name')} />
      </label>

      <label className="field">
        <span>OPERATOR <em>optional</em></span>
        <input className="in" placeholder="your handle" value={f.owner} onChange={set('owner')} />
      </label>

      <label className="field">
        <span>AUTHORIZATION ATTESTATION <em>required</em></span>
        <textarea
          className="in ta"
          rows={2}
          placeholder="e.g. Ticket SEC-1234 — I am authorized to test this asset"
          value={f.authorization}
          onChange={set('authorization')}
        />
      </label>

      <div className="two">
        <label className="field">
          <span>MODE</span>
          <select className="in" value={f.mode} onChange={set('mode')}>
            {MODES.map((m) => <option key={m.v} value={m.v}>{m.label}</option>)}
          </select>
        </label>
        <label className="field">
          <span>SCAN PROFILE</span>
          <select className="in" value={f.scan_profile} onChange={set('scan_profile')}>
            {PROFILES.map((p) => <option key={p.v} value={p.v}>{p.label}</option>)}
          </select>
        </label>
      </div>

      <label className="check">
        <input type="checkbox" checked={f.authorize_ip} onChange={set('authorize_ip')} />
        <span>authorize the resolved IP (/32) so scanners reach derived endpoints</span>
      </label>
      <label className="check">
        <input
          type="checkbox"
          checked={f.ai_probe}
          onChange={set('ai_probe')}
          disabled={!health?.llm?.configured}
        />
        <span>
          <b className="hl">AI agent</b> — after the scanners, the LLM hunts logic/auth/injection
          bugs and decides which gated tools (sqlmap/dalfox) to run on untested params
          {health?.llm?.configured ? '' : ' (LLM offline)'}
        </span>
      </label>
      <label className="check">
        <input
          type="checkbox"
          checked={f.ai_summary}
          onChange={set('ai_summary')}
          disabled={!health?.llm?.configured}
        />
        <span>AI executive brief {health?.llm?.configured ? '' : '(LLM offline)'}</span>
      </label>

      <button className="launch" type="submit" disabled={!canLaunch}>
        {busy ? '⣾ ENGAGEMENT IN PROGRESS…' : '⚡ LAUNCH ENGAGEMENT'}
      </button>
      <p className="fineprint">
        Non-destructive profile. Fail-closed scope. Every action is hash-chain audited.
        Only test assets you are authorized to test.
      </p>
    </form>
  )
}
