import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// In development the dashboard runs on Vite's server and talks to a locally running agent.
// In production the agent serves the built files itself (see --dashboard-dir).
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/ws': { target: 'ws://127.0.0.1:9090', ws: true },
      '/metrics': 'http://127.0.0.1:9090',
    },
  },
})
