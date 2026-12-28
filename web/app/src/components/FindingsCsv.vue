<script setup>
import { ref, watch } from 'vue'
import { download } from '../api.js'
import { plural, when } from '../format.js'
import { placeFilters, listOrder } from '../problems.js'

// The Findings page's "Download CSV": the findings its filters show, one row per place.
const props = defineProps({
  list: { type: Object, default: null }, // {q, asset, rows}: the page's filters, the asset picked, and how many rows (null = not known); no list = no button
  busy: Boolean, // the list is loading, so its number is of the filters before
})
const query = () => props.list && placeFilters(props.list.q, props.list.asset) + listOrder(props.list.q)
const saving = ref(false)
const error = ref('')
watch(query, () => { error.value = '' })
async function save() {
  if (saving.value || props.busy) return // aria-disabled, not disabled, so focus stays on it
  saving.value = true
  error.value = ''
  try { await download(`/v1/findings.csv?${query()}`, `berite-findings-${when(Date.now()).slice(0, 10)}.csv`) } catch (e) {
    if (e.status !== 401) error.value = `Couldn't download the CSV: ${e.message}.`
  } finally { saving.value = false }
}
</script>

<template>
  <button v-if="list || saving" class="btn" type="button" :aria-disabled="saving || busy" @click="save">{{ saving ? 'Downloading…' : `Download CSV${list.rows == null ? '' : `, ${plural(list.rows, 'row')}`}` }}</button>
  <p class="field-error" role="alert">{{ error }}</p>
</template>
