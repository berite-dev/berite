// Turns the Playwright JSON report of the accessibility specs into the Markdown of the PR comment.
// Usage: node a11y-report.mjs <report.json> <run URL>   (the workflow .github/workflows/accessibility.yml calls it)
import { readFileSync } from 'node:fs'

const [file, runUrl] = process.argv.slice(2)
const report = JSON.parse(readFileSync(file, 'utf8'))
const failed = []
const flakyTitles = [] // failed, then passed on the retry: listed, but not as a failure
const perBrowser = {} // project → { status: count }; the health gate runs once, for no browser
const walk = (suite) => {
  for (const s of suite.suites ?? []) walk(s)
  for (const spec of suite.specs ?? []) for (const t of spec.tests ?? []) {
    const p = t.projectName
    if (p !== 'health') (perBrowser[p] ??= {})[t.status] = (perBrowser[p][t.status] ?? 0) + 1
    const title = `${p} › ${spec.title}`
    if (t.status === 'flaky') flakyTitles.push(title)
    if (t.status !== 'unexpected') continue
    // axe failures print the expected-empty list as a diff: each `+   "rule: target"` line is one violation
    const msg = (t.results?.at(-1)?.error?.message ?? '').replace(/\x1b\[[0-9;]*m/g, '')
    const rules = msg.split('\n').map((l) => /^\s*\+\s+"(.+)",?$/.exec(l)?.[1]?.replace(/\\"/g, '"')).filter(Boolean)
    failed.push({ title, detail: rules.length ? rules : [msg.split('\n').find((l) => l.trim())?.trim() ?? 'see the run log'] })
  }
}
walk(report)
const counts = ({ expected = 0, unexpected = 0, flaky = 0, skipped = 0 }) =>
  `${unexpected ? `**${unexpected} failed** · ` : ''}${expected} passed · ${skipped} skipped${flaky ? ` · ${flaky} flaky` : ''}`
const md = ['<!-- berite-a11y -->', '### Accessibility check (WCAG 2.2 AA)', '']
md.push(`${report.stats?.unexpected ? '⚠️' : '✅'} ${counts(report.stats ?? {})}`)
const browsers = Object.entries(perBrowser).map(([b, c]) => [b, counts(c)])
if (browsers.length > 1) {
  md.push('')
  if (new Set(browsers.map(([, c]) => c)).size === 1) md.push(`Each of ${browsers.map(([b]) => b).join(', ')}: ${browsers[0][1]}`)
  else for (const [b, c] of browsers) md.push(`- ${b}: ${c}`)
}
if (failed.length) {
  md.push('', '| Check | What axe or the test found |', '|---|---|')
  const cell = (s) => s.replace(/\|/g, '\\|').replace(/`/g, "'").slice(0, 300)
  for (const f of failed) md.push(`| ${cell(f.title)} | ${f.detail.map((d) => `\`${cell(d)}\``).join('<br>')} |`)
}
if (flakyTitles.length) md.push('', `Flaky (failed once, passed on the retry): ${flakyTitles.join(' · ')}`)
md.push('', `A failing check blocks the merge. [Run log](${runUrl}). For UI changes, also try the keyboard and 200% zoom by hand.`)
console.log(md.join('\n'))
