import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// The gateway serves the built SPA under /dashboard/ with a strict CSP
// (no inline script/style, no data: URIs), so the build must not emit any.
export default defineConfig({
  base: '/dashboard/',
  plugins: [react(), tailwindcss()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    // Never inline assets as data: URIs (img-src 'self' only).
    assetsInlineLimit: 0,
    // The polyfill injects inline code; evergreen browsers need none.
    modulePreload: { polyfill: false },
    cssCodeSplit: false,
    sourcemap: false,
  },
  server: {
    proxy: { '/api': 'http://127.0.0.1:8081' },
  },
})
