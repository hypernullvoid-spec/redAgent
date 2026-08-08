// Thin API client for the FastAPI bridge. All calls are same-origin (prod) or
// proxied by Vite (dev), so no base URL juggling.

async function j(url, opts) {
  const res = await fetch(url, opts)
  if (!res.ok) {
    let detail = res.statusText
    try {
      const body = await res.json()
      detail = body.detail || detail
    } catch { /* ignore */ }
    throw new Error(detail)
  }
  return res.json()
}

export const api = {
  health: () => j('/api/health'),
  start: (params) =>
    j('/api/engagements', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    }),
  get: (id) => j(`/api/engagements/${id}`),
  list: () => j('/api/engagements'),
}
