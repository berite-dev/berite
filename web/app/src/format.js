// Formatting shared by the views. Values stay in the API's shape; these only render them.
import { shallowRef, nextTick } from 'vue'

/** Focuses the element with this id once Vue has rendered it. */
export const focusId = async (id) => { await nextTick(); document.getElementById(id)?.focus() }
/** A count in en digits, or a dash for null. */
export const dash = (n) => (n == null ? '—' : n.toLocaleString('en'))

export const SEVERITIES = ['critical', 'high', 'medium', 'low']
export const sevRank = (s) => { const i = SEVERITIES.indexOf(s); return i < 0 ? SEVERITIES.length : i }
export const sevClass = (s) => `sev-${SEVERITIES.includes(s) || s === 'info' ? s : 'low'}` // info: DAST, below low

/** "2026-10-27 07:06" in local time; a grey dash is the caller's job for null. */
export function when(iso) {
  if (!iso) return ''
  const d = new Date(iso), p = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`
}

/** "28 Dec" in local time, with the year when it isn't this one: a date inside a sentence. */
export const dayText = (iso) => new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: new Date(iso).getFullYear() === new Date().getFullYear() ? undefined : 'numeric' })

/** pkg:npm/%40scope/name@1.2.3?x=y -> @scope/name@1.2.3 */
export function pkg(purl) {
  const m = /^pkg:[^/]+\/([^?#]+)/.exec(purl ?? '')
  if (!m) return ''
  try { return decodeURIComponent(m[1]) } catch { return m[1] } // a scanner's purl may hold a bad escape (%ZZ, non-UTF-8): show it as stored
}

/** "GET /login" for a DAST finding's URL; the origin shows as its repository. */
function urlPath(f) {
  let p = f.url ?? ''
  try { p = new URL(p).pathname } catch { /* not a URL: show as stored */ }
  return [f.method, p].filter(Boolean).join(' ')
}

/** Where a finding lives: file:line for code, package@version for a dependency, method + URL path for DAST. */
// the UI word for kind `sast` is "Code"; every other kind shows as the API spells it
export const kindName = (k) => ({ sast: 'Code', cloud: 'Cloud', crypto: 'Crypto' }[k] ?? k)
/** The kinds as the Kind filter and the menu name them, and the order in which the menu and the dashboard list them. */
export const KIND_NAMES = { secret: 'Secrets', dependency: 'Dependencies', iac: 'IaC', license: 'Licenses', dast: 'DAST', sast: 'Code', cloud: 'Cloud', crypto: 'Crypto' }
export const KIND_ORDER = ['dependency', 'sast', 'secret', 'iac', 'cloud', 'dast', 'license', 'crypto']
export const where = (f) => reveal(f.kind === 'dast' ? urlPath(f) : f.kind === 'cloud' ? shortResource(f.resource) : f.purl ? pkg(f.purl) : f.line && f.file ? `${f.file}:${f.line}` : f.file) || ''

// format, default-ignorable and variation-selector runes, controls and U+2028/9; tab and newline stay (the API's gap text keeps them)
const HIDDEN = /(?![\t\n])[\p{Cc}\p{Cf}\p{DI}\p{VS}\u2028\u2029]/gu
/** A scanned file name (or gap text) with its hidden runes written out as \u{202E}: names are stored raw, and an RLO reorders even inside <bdi>. */
export const reveal = (s) => s && s.replace(HIDDEN, (c) => `\\u{${c.codePointAt(0).toString(16).toUpperCase()}}`)

// cloud providers as the UI names them, with what each calls its account, resource id and region
// (Prowler gives the Azure tenant as the account of tenant-wide Entra results; a GCP resource uid is often a numeric id)
export const CLOUDS = { aws: ['AWS', 'Account', 'Resource ARN', 'Region'], azure: ['Azure', 'Subscription or tenant', 'Resource ID', 'Location'], gcp: ['GCP', 'Project', 'Resource', 'Region'], oci: ['OCI', 'Tenancy', 'Resource', 'Region'], kubernetes: ['Kubernetes', 'Cluster', 'Resource', 'Namespace'] }
export const cloudName = (p) => CLOUDS[p]?.[0] ?? p
/** "AWS · 000000000000": a cloud finding's account, or a cloud scan's accounts (none before it finished) */
export const cloudLabel = (p, accounts) => [cloudName(p), ...(accounts ?? [])].join(' · ')
/**
 * A cloud resource without what its row already says (account, region): arn:aws:ec2:us-east-1:123:instance/i-1 →
 * instance/i-1, an Azure id → its last type/name pair, a GCP name as is. A Kubernetes permission ("ServiceAccount/x has
 * ClusterRole/y through …") → who holds it.
 */
export function shortResource(r) {
  if (!r) return ''
  if (r.startsWith('arn:')) return r.split(':').slice(5).join(':') || r
  const k8s = /^([A-Z][A-Za-z]+\/\S+) has /.exec(r)
  if (k8s) return k8s[1]
  const az = /\/providers\/.*?([^/]+\/[^/]+)$/.exec(r)
  return az ? az[1] : r
}

/** owner/repo (GitLab: group/…/project) of a repo URL https://host/owner/repo, as the API's full_name. */
export const fullName = (url) => url.replace(/^https:\/\/[^/]+\//, '')

// each git host's provider, filled from GET /v1/repos by getRepos(): a self-hosted host can be GitLab or Gitea
export const gitHosts = shallowRef({})
/** 'github' | 'gitlab' | 'gitea' of a repo URL; a host the API doesn't list (yet, or any more) and that has no repository reads as GitLab, as before Gitea. */
export const repoProvider = (url) => { const h = url.split('/')[2]; return gitHosts.value[h] ?? (h === 'github.com' ? 'github' : 'gitlab') }

/**
 * " · GitLab" when another of `urls` has the same owner/repo on another provider, else '', so github.com/acme/app
 * and its GitLab or Gitea twin don't read as one repo; two hosts of one provider with the same path get the host
 * instead. The nbsp keeps "· GitLab" together when a narrow cell wraps.
 */
export function twin(url, urls) {
  const twins = urls.filter((u) => u && u !== url && fullName(u) === fullName(url))
  return twins.length ? ` ·\u00a0${twins.some((u) => repoProvider(u) === repoProvider(url)) ? url.split('/')[2] : providerName(repoProvider(url))}` : ''
}

/** A ref as people read it: a full commit sha (a PR head) cut to 7 characters, a branch as is. */
export const shortRef = (ref) => (/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(ref ?? '') ? ref.slice(0, 7) : ref ?? 'HEAD')

/** An image ID as `docker images` shows it: sha256:1a2b… → 1a2b3c4d5e6f (image_digest, a registry's digest). */
export const shortDigest = (d) => d.replace(/^sha(256|512):/, '').slice(0, 12)
/** What is known of a registry's image (scan.registry) as [label, text, title]; what isn't known is left out. */
export const registryFacts = (r) => [['Tag', r?.tag], ['Digest', r?.digest && shortDigest(r.digest), r?.digest], ['Platform', reveal(r?.platform)],
  ['Size', r?.size && `${bytes(r.size)} compressed`], ['Pushed', when(r?.pushed_at)]].filter(([, text]) => text)

/** A Go dependency finding's govulncheck verdict; '' when unknown (null), which is every other finding too. */
export const reachText = (f) => (f.reachable == null ? '' : f.reachable ? 'Reachable' : 'Not reachable')

// null = not rated (an OSV-only finding, or no EPSS yet), never shown as 0
/** "Known exploited · ransomware" for a CISA KEV entry; '' otherwise. */
export const kevText = (f) => (f.kev ? `Known exploited${f.kev_ransomware ? ' · ransomware' : ''}` : '')
/** "EPSS 97%"; '' for null. Under 1% and over 99% say so, so a 0.0004 never reads 0% and 0.99999 never 100%. */
export function epssText(f) {
  if (f.epss == null) return ''
  const p = f.epss * 100
  return `EPSS ${p < 1 ? '<1' : p > 99 && f.epss < 1 ? '>99' : Math.round(p)}%`
}
/** The detail's risk: "100 / 100" (Grype's 0–100, rounded), or why it has none. */
export const riskText = (f) => (f.risk != null ? `${f.risk > 0 && f.risk < 1 ? '<1' : Math.round(f.risk)} / 100`
  : `Not rated (${f.kev == null ? 'only reported by a scanner without exploit data' : 'no EPSS score for it yet'})`)
/** The risk's one-line why from the inputs present; the CVSS score isn't stored, so the severity stands in for it. */
export const riskWhy = (f) => (f.kev == null && f.epss == null ? ''
  : [f.kev && 'Known exploited (CISA KEV)', f.kev && f.kev_ransomware && 'ransomware', epssText(f), f.severity && `${f.severity[0].toUpperCase()}${f.severity.slice(1)} severity`].filter(Boolean)
    .map((p) => p.replace(/ /g, '\u00a0')).join(' · ')) // nbsp: a narrow rail breaks between the parts, never inside one

/** A pull request as its provider writes it: GitHub and Gitea #12, GitLab merge request !12. */
export const prTag = (url, n) => `${repoProvider(url) === 'gitlab' ? '!' : '#'}${n}`
/** A repo scan's ref, + its PR: "0c5d8e1 #12" */
export const refText = (s) => shortRef(s.ref) + (s.pr ? ` ${prTag(s.repo, s.pr)}` : '')

/** A scan's name in a list: a registry's image goes without its host, else beside the open menu and on a phone every row would read the same. */
export const scanName = (s, scans) => (s.type === 'registry' ? s.image.slice(s.image.indexOf('/') + 1) : scanLabel(s, scans))

/** What a scan looked at: the directory, a DAST scan's target URL, an image ref, an SBOM's product, or a repo scan's owner/repo@ref, + its PR; `scans` tells twin repos apart. */
export const scanLabel = (s, scans = []) => (s.sbom ? `${s.sbom.product} (SBOM)` : null) ?? s.path ?? s.target ?? s.image ?? (s.cloud ? cloudLabel(s.cloud, s.cloud_accounts) : null) ?? (s.repo ? `${fullName(s.repo)}@${refText(s)}${twin(s.repo, scans.map((x) => x.repo))}` : '')

/**
 * Repository label for a finding's asset. Findings carry the absolute asset path, scans the path relative to the
 * scan root, so a scan's relative path that ends the asset names it; a repo scan's asset is the repo URL,
 * shown as owner/repo, or for a PR or another branch `<url>#pr/12` / `<url>@<ref>`, shown as owner/repo #12 /
 * owner/repo@ref; anything else shows as stored.
 */
export function repoOf(asset, scans) {
  for (const s of scans) {
    const rest = s.repo && asset.startsWith(s.repo) ? asset.slice(s.repo.length) : null
    const pr = /^#pr\/(\d+)$/.exec(rest)
    if (rest === '' || pr || rest?.[0] === '@') {
      return fullName(s.repo) + (pr ? ` ${prTag(s.repo, pr[1])}` : rest && `@${shortRef(rest.slice(1))}`) + twin(s.repo, scans.map((x) => x.repo))
    }
    if (s.path && !s.path.startsWith('/') && s.path !== '.' && asset.endsWith(`/${s.path}`)) return s.path
  }
  return asset
}
/**
 * The Findings filter's label of a finding's asset: a cloud finding's asset is its provider, so its account goes with it;
 * an SBOM import's asset sbom://<product> reads "<product> (SBOM)" as in scanLabel, apart from a directory of that name.
 * A list passes one `memo` Map per pass: repoOf walks every scan, so it runs once per asset, not once per finding.
 */
export const assetOf = (f, scans, memo = new Map()) => (f.kind === 'cloud' ? cloudLabel(f.asset, [f.account])
  : f.asset.startsWith('sbom://') ? `${f.asset.slice(7)} (SBOM)` : memo.get(f.asset) ?? memo.set(f.asset, repoOf(f.asset, scans)).get(f.asset))

/** Prowler's remediation is Markdown: its **bold** and `code` marks dropped, so it reads as plain text (never rendered as HTML). */
export const plainMd = (t) => t.replace(/\*\*([^*\n]+)\*\*/g, '$1').replace(/`([^`\n]+)`/g, '$1')

/** Scanner text in blocks: a run of "* " lines is a list, the rest stays text. Rendered as text, never HTML. */
export function blocks(text) {
  const out = []
  for (const line of text.split('\n')) {
    const item = /^\s*\*\s+(.*)$/.exec(line)
    const last = out.at(-1)
    if (item) last?.items ? last.items.push(item[1]) : out.push({ items: [item[1]] })
    else if (last && !last.items) last.text += `\n${line}`
    else out.push({ text: line })
  }
  return out.map((b) => (b.items ? b : { text: b.text.trim() })).filter((b) => b.items || b.text)
}

/**
 * A model's answer in blocks: ``` fenced code as {code}, the rest as paragraphs of {parts}, where odd parts were
 * `quoted` (shown as code). Rendered as text, never HTML, so a link or a tag in it stays inert text.
 */
export const aiBlocks = (t) => t.split(/^[ \t]*```.*$\n?/m).flatMap((s, i) => (i % 2 ? (s.trim() ? [{ code: dedent(s) }] : [])
  : s.replace(/\*\*([^*\n]+)\*\*/g, '$1').replace(/^#{1,6}\s+/gm, '').split(/\n\s*\n/).map((p) => p.trim()).filter(Boolean).map((p) => ({ parts: p.split('`') }))))
export const VERDICTS = { true_positive: 'Likely a real issue', false_positive: 'Likely a false positive', unsure: 'Not sure' }

export const plural = (n, one, many = `${one}s`) => `${n.toLocaleString('en')} ${n === 1 ? one : many}`

// triage reasons, as the UI says them; ignore_file and vex are set by a file or a VEX statement, never by the Ignore form
export const REASONS = { false_positive: 'false positive', accepted_risk: 'accepted risk', ignore_file: '.beriteignore', vex: 'VEX' }
/** A finding's status as its row says it: "ignored by .beriteignore" / "ignored by VEX", else the status. */
export const statusText = (f) => (['ignore_file', 'vex'].includes(f.ignored_reason) ? `ignored by ${REASONS[f.ignored_reason]}` : f.status)

/** A VEX statement's status as people read it (OpenVEX words; CycloneDX states arrive already mapped). */
export const vexStatus = (v) => ({ not_affected: 'Not affected', fixed: 'Fixed', affected: 'Affected', under_investigation: 'Under investigation' })[v.status] ?? v.status
/** The asset VEX documents are stored on: a repo's PR (#pr/12) and branch (@ref) assets use the repo's own. */
export const vexBase = (asset) => (/^https:\/\//.test(asset) ? asset.replace(/#pr\/\d+$|@.*$/, '') : asset)
/** Triage an agent made over MCP, from the note's mark: 'ignored' ("[via MCP] <note>"), 'restored' (the trace
 * "[via MCP] restored (was ignored as …)" an MCP restore leaves on an open or fixed finding; a REST restore clears it), else ''. */
export const viaMcp = (f) => (!f.ignored_note?.startsWith('[via MCP] ') || ['ignore_file', 'vex'].includes(f.ignored_reason) ? ''
  : f.status === 'ignored' ? 'ignored' : 'restored')

/** A license finding's license as the UI says it ("unknown" means the lockfile gave none). */
export const licenseText = (f) => (f.license === 'unknown' ? 'No license found' : f.license)

/** Why a license finding exists; rule_id is license-unknown or license-denied. The API doesn't expose the list in effect. */
export const licenseWhy = (f) => (f.rule_id === 'license-denied'
  ? `${f.license} is on the license deny list (BERITE_LICENSE_DENY on the worker; by default the source-available licenses BUSL-1.1, SSPL-1.0, Elastic-2.0 and Commons-Clause).`
  : `${reveal(f.file) || 'The lockfile'} lists this package without a license, so Berite can’t tell what it may be used under. Check the package’s own license.`)

// what a crypto finding's rule looks at; weak-key and dsa judge the algorithm a key or certificate uses
const CRYPTO_ASSETS = { 'cert-expired': 'Certificate', 'cert-expiring': 'Certificate', 'private-key': 'Private key', 'private-key-encrypted': 'Encrypted private key', 'weak-key': 'Key algorithm', dsa: 'Key algorithm', 'weak-signature': 'Certificate' }
const CRYPTO_LABELS = { Certificate: 'Subject', 'Classical security level': 'Security level' }
/**
 * A crypto finding's detail rows [label, value]: its asset, the "Label: value" lines of its description (a
 * certificate's "Valid from A until B" as two dates), its path, other paths and layer. Text only.
 */
export function cryptoRows(f) {
  const rows = [], also = []
  for (const line of (f.description ?? '').split('\n').filter(Boolean)) {
    const valid = /^Valid from (\S+) until (\S+)$/.exec(line), [, k, v] = /^([^:]{1,40}): (.+)$/.exec(line) ?? []
    if (valid) rows.push(['Valid from', valid[1].replace(/T.*/, '')], ['Valid until', valid[2].replace(/T.*/, '')]) // UTC dates, as the title's
    else if (k === 'Also at') also.push([k, v])
    else rows.push(k ? [CRYPTO_LABELS[k] ?? k, v] : ['Details', line])
  }
  return [['Asset', CRYPTO_ASSETS[f.rule_id.replace(/^berite\.crypto\./, '')] ?? 'Crypto asset'], ...rows, ['Path', reveal(f.file) || '—'], ...also, ['Layer', f.resource || '—']]
}
/** "Crypto inventory: 3 certificates, 3 keys (2 private), 3 algorithms · 150 trust-store certificates not checked." (scan.crypto) */
export const cryptoText = (c) => `Crypto inventory: ${plural(c.certificates, 'certificate')}, ${plural(c.keys, 'key')}${c.private_keys ? ` (${c.private_keys.toLocaleString('en')} private)` : ''}, ${plural(c.algorithms, 'algorithm')}${c.trust_store ? ` · ${plural(c.trust_store, 'trust-store certificate')} not checked` : ''}.`

/** A finding's name. Prowler's check title states the passing state ("S3 bucket is not publicly accessible…"), so a
 * cloud finding is named by its own failure message (status_extended, the API's `description`). */
export const findingTitle = (f) => (f.kind !== 'cloud' ? f.title : f.description?.trim() || `Failed: ${f.title}`)

/** The row's extra fact: a dependency's lowest fix version (fixed_in is ascending), an IaC resource, a DAST parameter, a
 * cloud finding's check (its title). A license title already names the license. */
export function rowNote(f) {
  // a Kubernetes finding's title already names its check, so its id
  if (f.kind === 'cloud') return `Check: ${f.asset === 'kubernetes' ? f.rule_id : f.title}`
  if (f.kind === 'dependency') return f.fixed_in?.length ? `Fixed in ${f.fixed_in[0]}` : 'No fix known yet'
  // a missing-header rule id already ends in its header
  if (f.kind === 'dast') return f.parameter && !f.rule_id.endsWith(`:${f.parameter}`) ? `parameter ${f.parameter}` : ''
  return f.kind === 'iac' ? f.resource ?? '' : ''
}

/** A purl without its version and qualifiers: a problem covers every version of its package. */
export const packageUrl = (purl) => reveal((purl ?? '').split(/[?#]/)[0].replace(/@[^@/]*$/, ''))

/** "3 open, 17 ignored, 5 fixed": a problem's places by status, without the zeros. */
export const tally = (g) => ['open', 'ignored', 'fixed'].filter((s) => g[s]).map((s) => `${g[s].toLocaleString('en')} ${s}`).join(', ')

/**
 * A problem row's facts as [text, class], in the row's order. `status` is the list's status filter; `twin`: another row
 * has the same name (openssl of Debian and of Alpine), so the package URL tells them apart.
 */
export function problemFacts(g, status = 'open', twin = false) {
  const dep = g.kind === 'dependency', rule = reveal(g.place.rule_id), n = (x) => x.toLocaleString('en')
  return [
    [kindName(g.kind)],
    dep && twin && [packageUrl(g.place.purl)],
    g.kev && ['Known exploited', 'tag kev'],
    g.epss != null && [epssText(g), 'nobr'],
    g.reachable ? [g.places === 1 ? 'Reachable' : `Reachable in ${n(g.reachable)} of ${n(g.places)}`, 'tag'] : g.not_reachable === g.places && ['Not reachable', 'nobr'],
    dep ? [plural(g.rules, 'vulnerability', 'vulnerabilities'), 'nobr'] : g.kind === 'cloud' ? [`Check: ${rule}`] : g.kind !== 'license' && g.title !== rule && [rule],
    dep && [g.fixed_in.length ? `Fixed in ${reveal(g.fixed_in[0])}` : !g.fixable ? 'No fix known yet' : g.rules === 1 ? 'fix available' : `fix for ${g.fixable === g.rules ? 'all' : n(g.fixable)}`, 'nobr'],
    status !== 'open' ? [tally(g)] : g.ignored > 0 && [`${n(g.ignored)} ignored`, 'tag'],
  ].filter(Boolean)
}

/** A scan's open findings per kind (findings_by_kind), e.g. "2 secrets, 13 dependencies"; zero kinds are left out. */
const KINDS = [['secret', 'secret'], ['dependency', 'dependency', 'dependencies'], ['iac', 'IaC', 'IaC'], ['license', 'license', 'licenses'], ['dast', 'DAST finding', 'DAST findings'], ['sast', 'code finding', 'code findings'], ['cloud', 'cloud finding', 'cloud findings'], ['crypto', 'crypto finding', 'crypto findings']]
// nbsp inside an item, so "29 IaC" never breaks across lines
export const byKind = (s) => KINDS.filter(([k]) => s.findings_by_kind?.[k]).map(([k, one, many]) => plural(s.findings_by_kind[k], one, many).replace(' ', '\u00a0')).join(', ')

// what closes a coverage gap (`fix`); older scans have no `fix`, and their gaps were all closed by pinning
const GAP_FIX = { pin: 'pin exact versions', lockfile: 'add a lockfile' }
export function gapHint(gaps) {
  const fixes = Object.keys(GAP_FIX).filter((k) => gaps.some((g) => (g.fix ?? 'pin') === k)).map((k) => GAP_FIX[k])
  return fixes.length ? `${fixes.join(' or ').replace(/^./, (c) => c.toUpperCase())}, then scan again.` : ''
}
// a gap's own fix sentence (Go gaps), once per panel; split on backticks so odd parts render as <code>
export const gapSentences = (gaps) => [...new Set(gaps.map((g) => g.fix ?? '').filter((f) => f.includes(' ')))].map((f) => `${f}.`.split('`'))

/** "13 dependencies not checked" (coverage gaps), '' when the scan checked them all or predates the count. */
export const unchecked = (s) => (s.unchecked_dependencies ? `${plural(s.unchecked_dependencies, 'dependency', 'dependencies')} not checked` : '')

/** "07:06" today, else the date; for "finished …" lines. */
export const whenShort = (iso) => (new Date(iso).toDateString() === new Date().toDateString() ? when(iso).slice(11) : when(iso).slice(0, 10))

/** 45 s, 1 min 19 s, 2 h 3 min (nbsp keeps a number with its unit); `b` may be a Date.now() number */
export function duration(a, b) {
  if (!a || !b) return ''
  const s = Math.max(0, Math.round(((typeof b === 'number' ? b : Date.parse(b)) - Date.parse(a)) / 1000))
  if (s < 60) return `${s}\u00a0s`
  if (s < 3600) return `${Math.floor(s / 60)}\u00a0min ${s % 60}\u00a0s`
  return `${Math.floor(s / 3600)}\u00a0h ${Math.floor((s % 3600) / 60)}\u00a0min`
}

// The scan's error is a class (internal/scan errClass + FailStale); these say what happened and what to do, so the UI
// never shows the raw class. The age of a stale DB is not in the API yet.
export const ERRORS = {
  vulndb_stale: 'The vulnerability database is out of date. Run berite dbupdate, then scan again.',
  vulndb_missing: 'The vulnerability database is missing. Run berite dbupdate, then scan again.',
  path_rejected: 'That path is not a directory under the scan root. Check the folder name, then scan again.',
  scanner_failed: 'A scanner exited with an error. The worker log names it; scan again once it is fixed.',
  scanner_incomplete: 'A web app scanner didn’t finish all its checks, so nothing was marked fixed. The worker log has the details; scan again.',
  scanner_oom: 'A scanner ran out of memory in its sandbox. The worker log names it; scan a smaller folder or repository.',
  sandbox_error: 'A scanner sandbox could not start, or the worker stopped during the scan. Check that Docker is running, or on Kubernetes the events (kubectl -n berite get events), then scan again.',
  sandbox_denied: 'The Kubernetes cluster refused the scanner’s pod, so nothing was scanned. The worker log has the cluster’s reason; check that the chart’s admission policies match this Berite version.',
  timeout: 'The scan ran past its time limit (BERITE_SCAN_TIMEOUT). Raise the limit or scan a smaller folder.',
  interrupted: 'The worker stopped before the scan finished, for example on a restart. Scan again.',
  internal_error: 'Berite hit an internal error. The worker log has the details; scan again.',
  git_unsupported: 'This folder is a git worktree or submodule checkout, or uses a git index Berite can’t read. Scan the main checkout, or start the scan through the API with include_untracked.',
  git_copy_failed: 'A tracked file in this folder could not be read. Check the files’ permissions, then scan again.',
  target_rejected: 'That URL is no longer on the worker’s allow-list (BERITE_DAST_TARGETS). Add it there, then scan again.',
  dast_artemis: 'This scan asks for an Artemis run the worker’s BERITE_DAST_ARTEMIS no longer allows. The next scan uses the current setting. Set the same BERITE_DAST_ARTEMIS for api and worker.',
  dast_nuclei: 'This scan asks for Nuclei’s active checks, which the worker’s BERITE_DAST_NUCLEI no longer allows. The next scan uses the current setting. Set the same BERITE_DAST_NUCLEI for api and worker.',
  dast_network: 'The DAST network (BERITE_DAST_NETWORK) is missing, not internal, or holds a container that is not an allow-listed target. The worker log names it; fix that, then scan again.',
  request_cap: 'The web app scan ran past its window of BERITE_DAST_MAX_REQUESTS / BERITE_DAST_RATE seconds. Raise the limit, then scan again.',
  proxy_not_ready: 'The proxy that lets a scan reach its server didn’t open, so nothing was scanned. Restart the proxy: docker compose restart git-proxy (cloud scans: cloud-proxy, registry images: fetch-proxy), or on Kubernetes kubectl -n berite rollout restart deployment/berite-git-proxy (cloud scans: deployment/berite-cloud-proxy). If it is missing, run docker compose up -d; cloud-proxy and fetch-proxy also need cloud or registry in COMPOSE_PROFILES. Then scan again. If the server is on port 80, 3128 or 10250, a restart doesn’t help: these ports are never allowed, so give it another one.',
  git_network: 'The clone sandbox network is missing or not internal (BERITE_GIT_NETWORK). The worker log names it.',
  clone_failed: 'The repository could not be cloned. Check the branch or commit; a private repository also needs a login that may read it. An Admin sets it under Integrations.',
  git_cert: 'The Git server’s certificate isn’t trusted. If it comes from your own certificate authority or is self-signed, an Admin adds that certificate to the server under Integrations.',
  clone_timeout: 'The clone took over 5 minutes, so Berite stopped it. Check that the Git host is reachable, or scan a smaller repository.',
  repo_too_large: 'The repository is over the size or file limit at that ref (BERITE_REPO_MAX_BYTES, BERITE_REPO_MAX_FILES); nothing was checked out. Raise the limits or scan a smaller ref.',
  repo_deleted: 'The repository was removed from Berite before the scan started. Add it again to scan it.',
  repo_rejected: 'The worker refused this repository or ref. BERITE_GITLAB_URL or BERITE_GITEA_URL may have changed since the repository was added.',
  connection_deleted: 'The Git server of this repository was deleted in Berite, so nothing was scanned. An Admin saves one with the same address under Integrations. Then scan again.',
  connection_address: 'The Git server of this repository has another address in Berite now, so nothing was scanned. An Admin changes it back under Integrations, or adds one with the old address. Then scan again.',
  connection_unusable: 'Berite can’t use the login of this repository’s Git server, so nothing was scanned: it was changed outside Berite, or its key was lost. An Admin saves it again under Integrations. Then scan again.',
  image_missing: 'The image was no longer in this host’s Docker when the scan started. Pull or build it again, then scan again.',
  image_too_large: 'The image is over the size or file limit (BERITE_IMAGE_MAX_BYTES, BERITE_IMAGE_MAX_FILES; 8\u00a0GiB and 500,000 files by default), so it was not scanned. Raise the limits or scan a smaller image.',
  image_unsupported: 'A layer of this image is compressed with zstd or is damaged, so Berite can’t read it and nothing was scanned. Rebuild the image with gzip layers, then scan again.',
  registry_auth: 'The registry refused the login, so nothing was downloaded. Check there whether the login has expired or was deleted, then its password and permissions. Set the new login in BERITE_SCAN_REGISTRY_USER and BERITE_SCAN_REGISTRY_PASSWORD, run docker compose up -d, then scan again.',
  registry_unreachable: 'The registry could not be reached, gave an answer Berite can’t use, or took over 10 minutes. Check that it is running and that BERITE_SCAN_REGISTRY_URL is right, then scan again.',
  registry_cert: 'The registry’s certificate isn’t trusted, so nothing was downloaded. If it is internal or self-signed, set BERITE_SCAN_REGISTRY_CA_FILE to its CA (PEM), run docker compose up -d, then scan again.',
  registry_not_configured: 'Berite isn’t set up to scan this image, so nothing was downloaded. Check that BERITE_SCAN_REGISTRY_IMAGES has its line (a pattern like v2.* works only on Harbor, Gitea and Forgejo), that the login is set and that COMPOSE_PROFILES has registry. Then run docker compose up -d and scan again.',
  cloud_not_configured: 'The worker has no credentials for this cloud provider or cluster, so nothing was checked. Set them on the worker (see “Cloud accounts” or “Kubernetes clusters” in the docs), restart it, then scan again.',
  cloud_network: 'The cloud scan network (BERITE_CLOUD_NETWORK) is missing or not internal, so the scanner did not start. Add cloud to COMPOSE_PROFILES, run docker compose up -d, then scan again.',
  cloud_unreachable: 'The scanner could not reach the API of the cloud provider or cluster, or its certificate didn’t match, so nothing was checked. Check the address and the CA file on the worker, and that cloud-proxy runs, then scan again.',
  sbom_missing: 'The stored SBOM this rescan re-matches is gone, so nothing was checked. Import the product’s SBOM again.',
  cloud_auth: 'The cloud provider or the cluster rejected the worker’s credentials, or they have expired. Renew them on the worker, restart it, then scan again.',
}
// An SBOM import has no folder to make smaller; the docs say to split the SBOM.
const SBOM_OOM = 'A scanner ran out of memory in its sandbox. The worker log names it; split the SBOM, for example one per image or service, and import each part under its own product.'
// A registry's image is scanned again on its own, and nobody pulls it by hand.
const REGISTRY = {
  image_missing: 'The registry has no such image or tag, or no tag matches the pattern. Push the image, or correct its line in BERITE_SCAN_REGISTRY_IMAGES. The next scan looks for it again.',
  image_too_large: 'The image is over the size or file limit (BERITE_IMAGE_MAX_BYTES, BERITE_IMAGE_MAX_FILES; 8\u00a0GiB and 500,000 files by default), so it was not scanned. Raise the limits or push a smaller image. The next scan picks it up.',
  image_unsupported: 'Berite can’t read this image, so nothing was scanned: a layer is compressed with zstd or is damaged, or it isn’t a Linux container image. Push it again with gzip layers. The next scan picks it up.',
}
export const errorText = (e, type) => (type === 'sbom' && e === 'scanner_oom' ? SBOM_OOM : (type === 'registry' && REGISTRY[e]) || ERRORS[e]) ?? 'The scan failed. The worker log has the details; scan again.'
// the same classes in a few words, for a line that starts with the scan's name
const FAILS = {
  vulndb_stale: 'vulnerability data too old', vulndb_missing: 'no vulnerability data', path_rejected: 'folder not found', scanner_failed: 'a scanner failed',
  scanner_incomplete: 'a scanner didn’t finish', scanner_oom: 'a scanner ran out of memory', sandbox_error: 'a scanner couldn’t start', sandbox_denied: 'a scanner couldn’t start',
  timeout: 'ran past its time limit', interrupted: 'the worker stopped', internal_error: 'internal error', git_unsupported: 'git checkout not readable', git_copy_failed: 'a file couldn’t be read',
  target_rejected: 'URL not allowed', dast_artemis: 'settings changed', dast_nuclei: 'settings changed', dast_network: 'network not ready', request_cap: 'ran past its request limit',
  proxy_not_ready: 'proxy not ready', git_network: 'network not ready', clone_failed: 'could not be cloned', git_cert: 'certificate not trusted', clone_timeout: 'the clone took too long', repo_too_large: 'too large',
  repo_deleted: 'removed from Berite', repo_rejected: 'refused by the worker', image_missing: 'image not found', image_too_large: 'too large', image_unsupported: 'image not readable',
  connection_deleted: 'its Git server was deleted', connection_address: 'its Git server has another address', connection_unusable: 'its login can’t be used',
  registry_auth: 'login not accepted', registry_unreachable: 'registry not reachable', registry_cert: 'certificate not trusted', registry_not_configured: 'not set up',
  cloud_not_configured: 'not set up', cloud_network: 'network not ready', cloud_unreachable: 'not reachable', cloud_auth: 'login not accepted', sbom_missing: 'the stored SBOM is gone',
}
export const failText = (e) => FAILS[e] ?? 'failed'

// providers as GET /v1/repos reports them: token_set comes from the worker (null = none has reported yet)
const PROVIDERS = { github: ['GitHub', 'BERITE_GITHUB_TOKEN', 'BERITE_GITHUB_WEBHOOK_SECRET'], gitlab: ['GitLab', 'BERITE_GITLAB_TOKEN', 'BERITE_GITLAB_WEBHOOK_SECRET'],
  gitea: ['Gitea', 'BERITE_GITEA_TOKEN', 'BERITE_GITEA_WEBHOOK_SECRET'] }
export const providerName = (name) => PROVIDERS[name]?.[0] ?? name
/** Whether the repository `r` is on the Git server `p`, both from GET /v1/repos. `connection` is null for what .env sets. */
export const onServer = (r, p) => r.provider === p.name && (r.connection ?? null) === (p.connection ?? null)
/** Why there is no token to check: none is set, or no worker has said so yet. What came of the check says integrations.js. */
export function tokenText(p) {
  const [name, env] = PROVIDERS[p.name] ?? [p.name, 'its token']
  if (p.connection != null) return p.token_set === false ? `${name} has no login. An Admin adds one under Integrations.` : `${name}: no worker has reported yet.`
  return p.token_set === false ? `${name} has no token: set ${env}.` : `${name}: no worker has reported yet, so it is not known whether ${env} is set.`
}
export const webhookText = (p) => (p.webhook ? 'Webhook secret set.' : p.connection != null ? 'Webhooks off.' : `Webhooks off: set ${PROVIDERS[p.name]?.[2] ?? 'the webhook secret'}.`)
/** What a missing token means, '' when it is set or not known. */
export const noTokenText = (p) => (p?.token_set === false ? `${tokenText(p)} A public repository still clones; a private one fails.` : '')
/** Why a scan of the repository `r` will fail, '' when nothing is known to be wrong. `providers` as in GET /v1/repos. */
export function repoNote(r, providers) {
  const p = r && providers?.find((x) => onServer(r, x))
  return p || r?.connection == null ? noTokenText(p) : 'Its Git server was deleted in Berite. An Admin saves it again under Integrations.'
}

/** "Import · semgrep" for a SARIF upload (an import's scanner is its tool names, comma-separated), '' for a scan. */
export const importText = (s) => (s.type === 'import' ? `Import · ${s.scanner === 'import' ? 'SARIF' : s.scanner.split(',').join(', ')}` : '')

/** "acme-gateway 2.4.1 · CycloneDX 1.6 · 1,234 components (12 without a package URL, not checked)"; a CSV has no spec version */
export const sbomText = ({ product, version, format, spec_version: spec, components, without_purl: bare }) =>
  `${[product, version].filter(Boolean).join(' ')} · ${[format, spec].filter(Boolean).join(' ')} · ${plural(components, 'component')}${bare ? ` (${bare.toLocaleString('en')} without a package URL, not checked)` : ''}`

/**
 * The Content-Type of an SBOM upload, from its first bytes and file name: the API reads the format from it. Without .csv or
 * .json in the name, a first row with a "name" column makes it a CSV. In JSON, whichever key comes first wins (SPDX 3
 * JSON-LD names spdx only in its @context); anything else goes as CycloneDX, so the API's 400 says what's wrong.
 */
export function sbomType(head, name = '') {
  const table = () => !/^\s*\{/.test(head) && head.trimStart().split(/[\r\n]/, 1)[0].split(/[,;]/).some((c) => /^"?name"?$/i.test(c.trim()))
  if (/\.csv$/i.test(name) || (!/\.json$/i.test(name) && table())) return 'text/csv'
  const at = (re) => head.search(re) >>> 0 // not found (-1) becomes the largest index
  return at(/"spdxVersion"|spdx\.org\/rdf/) < at(/"bomFormat"/) ? 'application/spdx+json' : 'application/vnd.cyclonedx+json'
}

/** https://cwe.mitre.org/… for "CWE-78"; null for anything else, so scanner data never becomes a link target. */
export const cweUrl = (c) => (/^CWE-\d+$/.test(c) ? `https://cwe.mitre.org/data/definitions/${c.slice(4)}.html` : null)

/** The flagged code without its common indent (snippets keep the file's), so one line doesn't start mid-block. Text only. */
export function dedent(code) {
  const lines = code.replace(/\s+$/, '').split('\n')
  const cut = Math.min(...lines.filter((l) => l.trim()).map((l) => /^[ \t]*/.exec(l)[0].length))
  return lines.map((l) => l.slice(Math.min(cut, /^[ \t]*/.exec(l)[0].length))).join('\n')
}

/** "3.4 MiB" for a file picked for upload (the API's caps: SARIF 20 MiB, SBOM 50 MiB) and for a registry's image. */
export const bytes = (n) => (n < 1024 ? `${n}\u00a0B` : n < 1048576 ? `${(n / 1024).toFixed(1)}\u00a0KiB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)}\u00a0MiB` : `${(n / 1073741824).toFixed(1)}\u00a0GiB`) // nbsp: "9.4 KiB" never breaks

/** berite-tow-on-demand-scan-89; an SBOM import's product without the "(SBOM)" */
export const fileStem = (s) => `berite-${(s.sbom?.product ?? scanLabel(s)).replace(/^(https?:)?\/+/, '').replace(/[^\w.-]+/g, '_') || 'root'}-scan-${s.id}`
