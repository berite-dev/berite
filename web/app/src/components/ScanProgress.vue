<script setup>
// Progress bar and cancel for one queued/running scan: full on the scan page, compact in a scans list row.
// An ended scan or a running one without `progress` (from an older version) shows no bar: the view's own text stays.
import { ref, computed, watch, onUnmounted, nextTick } from 'vue'
import { cancelScan, isLive } from '../api.js'
import { duration, whenShort } from '../format.js'

const props = defineProps({ scan: { type: Object, required: true }, compact: Boolean, returnFocus: { type: String, default: '' } })
const emit = defineEmits(['update', 'refresh'])

const active = (x) => x.status === 'queued' || (x.status === 'running' && !!x.progress)
const shown = computed(() => active(props.scan))
// the scan page keeps the last bar, hidden, once the scan ends, so nothing below it moves (no layout shift)
const last = ref(null)
watch(() => props.scan, (x) => { if (active(x)) last.value = x; else if (last.value?.id !== x.id) last.value = null }, { immediate: true })
const s = computed(() => (shown.value ? props.scan : last.value ?? props.scan))
const p = computed(() => s.value.progress)
const queued = computed(() => s.value.status === 'queued')
const live = computed(() => isLive(s.value, now.value))

// the elapsed time ticks once a second on the scan page only, and never inside the live region
const now = ref(Date.now())
let timer = 0
watch(() => !props.compact && shown.value && !queued.value, (on) => {
  clearInterval(timer)
  if (on) timer = setInterval(() => { now.value = Date.now() }, 1000)
}, { immediate: true })
onUnmounted(() => clearInterval(timer))

// compact + queued: the row's state word already says it; the empty count keeps the columns of the cancel links aligned
const count = computed(() => (queued.value ? (props.compact ? '' : 'Queued') : props.compact ? `${p.value.done} of ${p.value.total}` : `${p.value.done} of ${p.value.total} checks done`))
const doing = computed(() => {
  if (queued.value || props.compact) return ''
  if (!live.value) return `no update since ${whenShort(p.value.updated_at)}`
  if (p.value.running.length) return `running ${p.value.running.join(', ')}`
  return p.value.done >= p.value.total ? 'saving the results' : ''
})
const elapsed = computed(() => (!props.compact && !queued.value && live.value ? duration(s.value.started_at, now.value) : ''))

watch(() => props.scan.id, () => { ask.value = false; canceling.value = false; error.value = '' })

// one-step confirm; the safe answer has focus, Esc says No
const ask = ref(false)
const busy = ref(false)
const canceling = ref(false) // 202 for a running scan: the worker stops it within 15 s; the views keep polling
const error = ref('')
const uid = computed(() => `scan-${s.value.id}-${props.compact ? 'row' : 'page'}`)
const focusId = async (id) => { await nextTick(); document.getElementById(id)?.focus() }
function open() { ask.value = true; error.value = ''; focusId(`${uid.value}-no`) }
function close() { ask.value = false; focusId(`${uid.value}-cancel`) }
async function yes() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    const next = await cancelScan(s.value.id)
    ask.value = false
    canceling.value = next.status !== 'canceled'
    emit('update', next)
    focusId(props.returnFocus) // the controls go away; focus lands on the scan's state, which says what happened
  } catch (e) {
    if (e.status === 409 || e.status === 404) { ask.value = false; emit('refresh'); focusId(props.returnFocus) } // it ended meanwhile
    else if (e.status !== 401) error.value = `Couldn't cancel the scan: ${e.message}.`
  } finally { busy.value = false }
}
</script>

<template>
  <div v-if="shown || (!compact && last)" class="prog" :class="{ compact, gone: !shown }" @click.stop>
      <p class="prog-label">
        <!-- the count is the polite live region: it changes only when `done` does; the running check and the clock are not live -->
        <span :id="`${uid}-count`" :aria-live="compact ? null : 'polite'">{{ canceling ? 'Canceling…' : count }}</span>
        <template v-if="doing && !canceling"> · {{ doing }}</template>
        <template v-if="elapsed && !canceling"> · <span class="nobr">{{ elapsed }}</span></template>
      </p>
      <div class="prog-row">
        <progress v-if="queued" :aria-labelledby="compact ? null : `${uid}-count`" :aria-label="compact ? `Scan ${s.id}: queued` : null" />
        <progress v-else :max="p.total" :value="p.done" :aria-labelledby="compact ? null : `${uid}-count`"
          :aria-label="compact ? `Scan ${s.id}: ${p.done} of ${p.total} checks done` : null" />
        <!-- after a 202 the worker stops a running scan within 15 s; the button stays in place, so nothing moves -->
        <button v-if="canceling" :class="compact ? 'link' : 'btn'" type="button" disabled>Canceling…</button>
        <button v-else-if="!ask" :id="`${uid}-cancel`" :class="compact ? 'link' : 'btn'" type="button" @click="open">Cancel scan<span v-if="compact" class="sr-only">&nbsp;{{ s.id }}</span></button>
        <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- Esc on a button inside bubbles up here; this element takes no focus -->
        <span v-else class="confirm" role="group" :aria-labelledby="`${uid}-q`" @keydown.esc.stop="close">
          <span :id="`${uid}-q`">Cancel this scan?</span>
          <button class="btn danger" type="button" :aria-disabled="busy" @click="yes">{{ busy ? 'Canceling…' : 'Yes' }}</button>
          <button :id="`${uid}-no`" class="btn" type="button" @click="close">No</button>
        </span>
      </div>
      <p class="field-error" role="alert">{{ error }}</p>
  </div>
</template>
