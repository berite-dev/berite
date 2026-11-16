// Gzipped size of the built JS + CSS (budget: 120 KB, task t_72c4ea6c). Run after `npm run build`.
import { readdirSync, readFileSync } from 'node:fs'
import { gzipSync } from 'node:zlib'
const dir = new URL('../landing/app/assets/', import.meta.url)
let total = 0
for (const f of readdirSync(dir).filter((f) => /\.(js|css)$/.test(f))) {
  const gz = gzipSync(readFileSync(new URL(f, dir)), { level: 9 }).length
  total += gz
  console.log(`${f.padEnd(32)} ${(gz / 1024).toFixed(1)} KB gz`)
}
console.log(`total ${(total / 1024).toFixed(1)} KB gz of 120 KB`)
if (total > 120 * 1024) process.exit(1)
