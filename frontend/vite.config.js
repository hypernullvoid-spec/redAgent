import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Dev server proxies API calls to the FastAPI bridge (default :8700), so
// `npm run dev` (UI on :5173) and the Python server can run side by side.
// `npm run build` emits ./dist, which the FastAPI server serves in production.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: process.env.SAFEGUARD_API || 'http://127.0.0.1:8700',
        changeOrigin: true,
      },
    },
  },
  build: { outDir: 'dist', emptyOutDir: true },
})
