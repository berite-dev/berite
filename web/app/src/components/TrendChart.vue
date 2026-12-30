<script setup>
// 30 days of findings, new above the line and fixed below it. Tab stops once, the arrow keys go from day to day, and the
// day under the pointer or the focus is said below. The same numbers stand in the page's table.
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { chart, dayWords, shortDay } from '../dashboard.js'

const props = defineProps({ days: { type: Array, required: true } })
const H = 116
const box = ref(null)
const width = ref(0)
const ro = new ResizeObserver(([e]) => { width.value = Math.floor(e.contentRect.width) })
onMounted(() => ro.observe(box.value))
onUnmounted(() => ro.disconnect())
const c = computed(() => (width.value > 100 ? chart(props.days, width.value, H) : null))
const words = computed(() => props.days.map((d) => `${shortDay(d.day)}: ${dayWords(d)}`))
const last = computed(() => props.days.length - 1)
const LABELS = [28, 21, 14, 7, 0] // days before today
const labels = computed(() => LABELS.filter((n) => width.value > 360 || n % 14 === 0).map((n) => last.value - n).filter((i) => i >= 0))
const has = (what) => c.value?.days.some((d) => d[what])

const chosen = ref(-1) // the day Tab stops at; -1 = today
const stop = computed(() => (chosen.value < 0 ? last.value : Math.min(chosen.value, last.value)))
const hovered = ref(-1), focused = ref(-1)
const shown = computed(() => (hovered.value < 0 ? focused.value : hovered.value)) // the day said below
function onKey(e, i) {
  const to = { ArrowLeft: i - 1, ArrowRight: i + 1, Home: 0, End: last.value }[e.key]
  if (to === undefined || e.altKey || e.ctrlKey || e.metaKey) return
  e.preventDefault()
  if (to < 0 || to > last.value) return
  chosen.value = to
  box.value.querySelectorAll('.day')[to].focus()
}
// a long number over the first or the last bar stays inside the chart
const anchor = (i) => (i < 2 ? 'start' : i > last.value - 2 ? 'end' : 'middle')
</script>

<template>
  <div class="trend">
    <div ref="box" class="chart">
      <svg v-if="c" :width="width" :height="H" role="group" aria-label="New and fixed findings on each of the last 30 days. Arrow keys go from day to day.">
        <defs><pattern id="hatch" width="4" height="4" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect class="t-hatch" width="2" height="4"/></pattern></defs>
        <g aria-hidden="true">
          <template v-for="t in c.ticks" :key="t.y"><path :class="t.zero ? 't-zero' : 't-grid'" :d="`M${c.L} ${t.y}H${width}`"/><text :x="c.L - 6" :y="t.y + 4" text-anchor="end">{{ t.text }}</text></template>
        </g>
        <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- a day has no page to open: the keys only move between days, whose names say the numbers -->
        <g v-for="(d, i) in c.days" :key="i" class="day" role="img" :aria-label="words[i]" :tabindex="i === stop ? 0 : -1"
          @focus="focused = i" @blur="focused = -1" @mouseenter="hovered = i" @mouseleave="hovered = -1" @keydown="onKey($event, i)">
          <rect class="hit" :x="c.L + c.slot * i" :y="c.top" :width="c.slot" :height="c.height"/>
          <!-- the pattern by an attribute: a url() in the stylesheet would look for it there -->
          <rect v-for="[cls, y, h] in d.bars" :key="cls" :class="cls" :fill="cls === 't-first' ? 'url(#hatch)' : null" :x="d.x" :y="y" :width="c.bw" :height="h"/>
          <circle v-if="d.none" class="t-none" :cx="d.cx" :cy="c.zero" r="2.5"/>
          <text v-if="d.missing" :x="d.cx" :y="c.zero - 4" text-anchor="middle">?</text>
          <template v-if="d.over"><path class="t-cut" :d="`M${d.x - 2} ${c.top + 11}l${c.bw + 4} -4`"/><text class="t-over" :x="d.cx" :y="c.top - 1" :text-anchor="anchor(i)">{{ d.over }}</text></template>
          <template v-if="d.under"><path class="t-cut" :d="`M${d.x - 2} ${c.top + c.height - 9}l${c.bw + 4} -4`"/><text class="t-over" :x="d.cx" :y="c.top + c.height + 9" :text-anchor="anchor(i)">{{ d.under }}</text></template>
        </g>
        <g aria-hidden="true"><text v-for="i in labels" :key="i" :x="i === last ? width : c.L + c.slot * (i + 0.5)" :y="H - 4" :text-anchor="i === last ? 'end' : 'middle'">{{ shortDay(days[i].day) }}</text></g>
      </svg>
    </div>
    <p class="legend">
      <span><svg width="10" height="10" aria-hidden="true"><rect class="t-new" width="10" height="10"/></svg>New (up)</span>
      <span v-if="days.some((d) => d.first)"><svg width="10" height="10" aria-hidden="true"><rect class="t-first" fill="url(#hatch)" width="10" height="10"/></svg>New, first scan</span>
      <span><svg width="10" height="10" aria-hidden="true"><rect class="t-fix" width="10" height="10"/></svg>Fixed (down)</span>
      <span v-if="has('none')"><svg width="10" height="10" aria-hidden="true"><circle class="t-none" cx="5" cy="5" r="2.5"/></svg>No result</span>
      <span v-if="has('missing')">? Not known</span>
    </p>
    <p class="readout" aria-hidden="true">{{ shown < 0 ? `${shortDay(days[0].day)} to ${shortDay(days[last].day)}` : words[shown] }}</p>
  </div>
</template>
