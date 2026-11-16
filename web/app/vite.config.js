import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// Built files land in the landing web dir, so the Go static handler serves them at /app/ (ADR-0001, D14).
export default defineConfig({
  base: '/app/',
  plugins: [vue()],
  build: {
    outDir: '../landing/app',
    emptyOutDir: true,
    modulePreload: { polyfill: false }, // the polyfill is dead weight in every browser we target
    assetsInlineLimit: 0, // no data: URIs; everything is a same-origin file (CSP default-src 'self')
  },
})
