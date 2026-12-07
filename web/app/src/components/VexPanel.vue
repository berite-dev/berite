<script setup>
import { ref, watch, nextTick } from 'vue'
import { api, uploadVex, deleteVex } from '../api.js'
import { when, plural, bytes } from '../format.js'

// The asset's VEX documents (uploads and SBOM-embedded ones), an upload form and a delete with a one-step confirm.
// tree: the asset has a scanned tree, so its own VEX files apply too; findings: every ignored finding (null = not loaded),
// to say how many findings a delete reopens.
const props = defineProps({ asset: { type: String, required: true }, tree: Boolean, findings: { type: Array, default: null } })
const emit = defineEmits(['change'])

const MAX = 5 * 1048576 // the API's cap
const FORMATS = { openvex: 'OpenVEX', cyclonedx: 'CycloneDX' }
const docs = ref(null) // null = loading
const loadError = ref('')
async function load() {
  loadError.value = ''
  try { docs.value = (await (await api(`/v1/vex?${new URLSearchParams({ asset: props.asset })}`)).json()).documents } catch (e) {
    if (e.status !== 401) loadError.value = `Couldn't load the VEX documents: ${e.message}.`
  }
}
watch(() => props.asset, () => { docs.value = null; load() }, { immediate: true })

const name = (d) => d.author || d.doc_id
const focusId = async (id) => { await nextTick(); document.getElementById(id)?.focus() }
const live = ref('')

const file = ref(null)
const uploading = ref(false)
const error = ref('')
function pick(e) {
  file.value = e.target.files[0] ?? null
  error.value = file.value?.size > MAX ? `This file is ${bytes(file.value.size)}; the limit is 5\u00a0MiB.` : ''
}
async function upload(e) {
  if (!file.value) { error.value = 'Choose a VEX file first.'; focusId('vex-file'); return }
  if (file.value.size > MAX || uploading.value) return
  uploading.value = true
  error.value = ''
  live.value = ''
  try {
    // the API reads the format from the Content-Type; OpenVEX has no registered type, so it goes as JSON
    const type = /"bomFormat"/.test(await file.value.slice(0, 65536).text()) ? 'application/vnd.cyclonedx+json' : 'application/json'
    const r = await uploadVex(props.asset, file.value, type)
    live.value = `Uploaded ${file.value.name}: ${plural(r.statements, 'statement')}, ${plural(r.matched, 'finding')} matched, ${r.ignored.toLocaleString('en')} now ignored${r.unmatched ? `, ${r.unmatched.toLocaleString('en')} matched nothing` : ''}.`
    e.target.reset()
    file.value = null
    await load()
    emit('change')
  } catch (err) {
    if (err.status !== 401) error.value = `Couldn't upload the file: ${err.message}.`
  } finally { uploading.value = false }
}

// one-step confirm; the safe answer has focus, Esc says No
const ask = ref(null) // the id of the document being deleted
const busy = ref(false)
const delError = ref('')
function openAsk(d) { ask.value = d.id; delError.value = ''; focusId(`vex-no-${d.id}`) }
function close(d) { ask.value = null; delError.value = ''; focusId(`vex-del-${d.id}`) }
// finding.vex is the statement that applies now, so these are the findings this document ignores
function question(d) {
  const n = props.findings?.filter((f) => f.ignored_reason === 'vex' && f.vex?.document_id === d.id).length
  if (n == null) return 'Delete this document? The findings it ignores reopen now.'
  if (!n) return 'Delete this document? It ignores no findings now.'
  return `Delete this document? ${plural(n, 'finding')} it ignores ${n === 1 ? 'reopens' : 'reopen'} now, unless another VEX statement covers ${n === 1 ? 'it' : 'them'}.`
}
async function remove(d) {
  if (busy.value) return
  busy.value = true
  delError.value = ''
  try { await deleteVex(d.id) } catch (e) {
    if (e.status !== 404) { // 404: already gone, so the row goes anyway
      if (e.status !== 401) delError.value = `Couldn't delete the document: ${e.message}.`
      busy.value = false
      return
    }
  }
  ask.value = null
  busy.value = false
  live.value = `Deleted the document by ${name(d)}.`
  await load()
  emit('change')
  focusId('vex-file')
}
</script>

<template>
  <section class="panel pad vexdocs" aria-labelledby="vex-h">
    <h2 id="vex-h">VEX documents{{ docs ? ' ' : '' }}<span v-if="docs" class="muted mono count">{{ docs.length.toLocaleString('en') }}</span></h2>
    <p class="muted">Statements from a vendor or your team on whether a known vulnerability affects these packages. Not affected and fixed ignore the matching dependency findings; affected and under investigation keep them open, with the statement shown.</p>
    <p v-if="loadError" class="field-error" role="alert">{{ loadError }} <button class="link" type="button" @click="load">Retry</button></p>
    <ul v-else-if="docs?.length" class="vex-docs">
      <li v-for="d in docs" :key="d.id">
        <div class="vex-doc">
          <strong>{{ d.author || 'No author named' }}</strong>
          <span class="mono muted">{{ d.doc_id }}</span>
          <span class="muted">{{ FORMATS[d.format] ?? d.format }} v{{ d.version }} · {{ plural(d.statements, 'statement') }}, {{ plural(d.matched, 'finding') }} matched ·
            <template v-if="d.source === 'sbom'">in the SBOM of <RouterLink :to="`/scans/${d.scan_id}`">scan {{ d.scan_id }}</RouterLink></template>
            <template v-else>uploaded <span class="mono">{{ when(d.uploaded_at) }}</span></template></span>
        </div>
        <button v-if="ask !== d.id" :id="`vex-del-${d.id}`" class="btn" type="button" @click="openAsk(d)">Delete<span class="sr-only"> the document by {{ name(d) }}</span></button>
        <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- Esc on a button inside bubbles up here; this element takes no focus -->
        <div v-else class="confirm" role="group" :aria-labelledby="`vex-q-${d.id}`" @keydown.esc.stop="close(d)">
          <span :id="`vex-q-${d.id}`">{{ question(d) }}</span>
          <button class="btn danger" type="button" :aria-disabled="busy" @click="remove(d)">{{ busy ? 'Deleting…' : 'Delete' }}</button>
          <button :id="`vex-no-${d.id}`" class="btn" type="button" @click="close(d)">Cancel</button>
          <p class="field-error" role="alert">{{ delError }}</p>
        </div>
      </li>
    </ul>
    <p v-else-if="docs">No documents for this asset yet.</p>
    <p v-if="tree" class="hint vex-tree">VEX files at the root of the scanned code (<code>.openvex.json</code>, <code>.vex/*.json</code>) apply on every scan without an upload; the scan’s VEX line counts them.</p>

    <form class="vex-up" novalidate aria-label="Upload VEX" @submit.prevent="upload">
      <label for="vex-file">VEX file</label>
      <input id="vex-file" type="file" name="vex" class="file" accept=".json,application/json,application/openvex+json,application/vnd.cyclonedx+json"
        aria-describedby="vex-file-hint vex-error" :aria-invalid="error ? 'true' : null" @change="pick">
      <button class="btn primary" type="submit" :aria-disabled="uploading">{{ uploading ? 'Uploading…' : 'Upload VEX' }}</button>
      <p id="vex-file-hint" class="hint"><template v-if="file">{{ file.name }}: {{ bytes(file.size) }}. </template>OpenVEX or CycloneDX VEX JSON, up to 5&nbsp;MiB. It applies at once and on every later scan; a higher version of the same document replaces it.</p>
      <p id="vex-error" class="field-error" role="alert">{{ error }}</p>
    </form>
    <p class="hint" role="status">{{ live }}</p>
  </section>
</template>
