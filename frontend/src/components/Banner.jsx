// ASCII wordmark with a subtle glitch. Pure decoration — sets the "operator
// console" tone without being noisy.
const ART = String.raw`
 ___   __   ___  ___  ___  _   _   __   ___  ___
/ __| /  \ | __|| __|/ __|| | | | / _\ | _ \|   \
\__ \| /\ || _| | _|| (_ || |_| || _ ||   /| |) |
|___/|_||_||_|  |___|\___| \___/ |_||_||_|_\|___/
`

export default function Banner() {
  return (
    <div className="banner">
      <pre className="banner-art glitch" data-text={ART} aria-hidden="true">{ART}</pre>
      <div className="banner-sub">
        <span className="tag red">RED</span>
        <span className="tag blue">BLUE</span>
        <span className="tag">AI</span>
        <span className="banner-title">SAFEGUARD RED-TEAM CONSOLE</span>
        <span className="cursor">█</span>
      </div>
    </div>
  )
}
