<script setup>
// One answer from the user's own model (explain, fix or triage) in the finding detail. The model's words are data:
// text interpolation only, never v-html, so a link or a tag in them stays inert text. It never changes the finding.
import { computed } from 'vue'
import { may } from '../api.js'
import { aiBlocks, duration, whenShort, VERDICTS } from '../format.js'

const props = defineProps({
  r: { type: Object, required: true }, // a record of GET /v1/findings/{id}/ai
  label: { type: String, required: true },
  now: { type: Number, required: true }, // ticks while it is pending
  lastScan: { type: Number, default: 0 }, // the finding's last_seen_scan_id
})
defineEmits(['again'])

const pending = computed(() => props.r.status === 'pending')
const out = computed(() => (props.r.status === 'done' && !props.r.triage ? aiBlocks(props.r.output ?? '') : []))
</script>

<template>
  <div class="ai-answer" :aria-busy="pending">
    <p class="ai-head">
      <strong class="ai-label"><span class="tag">AI</span> {{ label }}</strong>
      <span class="muted">
        <span class="mono">{{ r.model }}</span> ·
        <template v-if="pending">waiting <span class="nobr">{{ duration(r.created_at, now) }}</span></template>
        <template v-else>{{ r.status === 'failed' ? 'failed' : 'answered' }} <span class="mono">{{ whenShort(r.finished_at ?? r.created_at) }}</span><template v-if="r.status === 'done' && r.duration_ms != null"> in&nbsp;{{ duration(r.created_at, Date.parse(r.created_at) + r.duration_ms) }}</template></template>
        <template v-if="r.scan_id < lastScan"> · before the last scan</template>
      </span>
    </p>
    <template v-if="pending"><span class="skel" /><span class="skel" /><span class="skel short" /></template>
    <p v-else-if="r.status === 'failed'"><strong class="no">No answer.</strong> {{ r.message || 'The worker’s log says why.' }}</p>
    <template v-else-if="r.triage">
      <p><strong>{{ VERDICTS[r.triage.verdict] ?? r.triage.verdict }}</strong></p>
      <p>{{ r.triage.reason }}</p>
      <p class="hint">A suggestion only: Berite doesn’t change this finding.</p>
    </template>
    <template v-else>
      <template v-for="(b, i) in out" :key="i">
        <pre v-if="b.code" class="evidence"><code>{{ b.code }}</code></pre>
        <p v-else class="para"><template v-for="(t, j) in b.parts" :key="j"><code v-if="j % 2">{{ t }}</code><template v-else>{{ t }}</template></template></p>
      </template>
    </template>
    <!-- stays in place while pending, so focus never drops to the page -->
    <p v-if="may('member')"><button class="link again" type="button" :aria-label="`Ask again for the ${label.toLowerCase()}`" :aria-disabled="pending" @click="pending || $emit('again')">Ask again</button></p>
  </div>
</template>
