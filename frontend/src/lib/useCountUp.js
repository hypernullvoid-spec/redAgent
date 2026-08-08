import { useEffect, useRef, useState } from 'react'

// Small count-up animation for KPI numbers — the "pitch" flourish.
export function useCountUp(target, ms = 900) {
  const [n, setN] = useState(0)
  const raf = useRef(null)
  useEffect(() => {
    const to = Number(target) || 0
    const start = performance.now()
    const from = 0
    const tick = (t) => {
      const p = Math.min(1, (t - start) / ms)
      const eased = 1 - Math.pow(1 - p, 3) // easeOutCubic
      setN(Math.round(from + (to - from) * eased))
      if (p < 1) raf.current = requestAnimationFrame(tick)
    }
    raf.current = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf.current)
  }, [target, ms])
  return n
}
