import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// Built files land in the landing web dir, so the Go static handler serves them at /app/.
export default defineConfig({
  base: '/app/',
  plugins: [vue(), {
    // the built entry holds the first paint until main.js has set the stored theme, so a slow load shows no wrong theme;
    // shortcut: browsers without blocking="render" may paint the system theme first on a slow load, accept until they ship it
    name: 'entry-blocks-render',
    transformIndexHtml: { order: 'post', handler: (html) => html.replace('<script type="module" crossorigin', '<script type="module" blocking="render" crossorigin') },
  }],
  build: {
    outDir: '../landing/app',
    emptyOutDir: true,
    modulePreload: { polyfill: false }, // the polyfill is dead weight in every browser we target
    assetsInlineLimit: 0, // no data: URIs; everything is a same-origin file (CSP default-src 'self')
  },
})
