// Contrast check for the app tokens: node contrast.mjs <tokens.css>
import { readFileSync } from 'node:fs'
const css = readFileSync(process.argv[2], 'utf8')
const [dark, light] = [1, 0].map((i) => css.replace(/light-dark\((#\w+),\s*(#\w+)\)/g, (_, l, d) => [l, d][i]))
const vars = (s) => Object.fromEntries([...s.matchAll(/--([\w-]+):\s*(#[0-9a-f]{6})/gi)].map((m) => [m[1], m[2]]))
const lum = (h) => { const c = [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2] }
const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05) }
for (const [name, t] of [['dark', vars(dark)], ['light', { ...vars(dark), ...vars(light) }]]) {
  console.log(`\n${name}`)
  for (const fg of ['text', 'muted', 'brand', 'sev-critical', 'sev-high', 'sev-medium', 'sev-low', 'fixed', 'control'])
    console.log(fg.padEnd(13), ['bg', 'surface', 'raised'].map((bg) => `${bg} ${ratio(t[fg], t[bg]).toFixed(2)}`).join('  '))
  console.log('on-brand/brand', ratio(t['on-brand'], t.brand).toFixed(2), ' focus(brand)/bg', ratio(t.brand, t.bg).toFixed(2))
}
