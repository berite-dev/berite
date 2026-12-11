<!-- Test cases for berite.vue.inner-html-dynamic (opengrep --test). AGPL-3.0, see LICENSE. -->
<script setup lang="ts">
import { h, onMounted, ref } from 'vue'

const props = defineProps<{ html: string; title: string }>()
const box = ref<HTMLElement>()
const q = new URLSearchParams(location.search).get('q')

onMounted(() => {
  // ruleid: berite.vue.inner-html-dynamic
  box.value!.innerHTML = props.html
  // ruleid: berite.vue.inner-html-dynamic
  box.value!.innerHTML += `<li>${props.title}</li>`
  // ruleid: berite.vue.inner-html-dynamic
  document.write(props.html)
  // ok: berite.vue.inner-html-dynamic
  box.value!.innerHTML = ''
  // ok: berite.vue.inner-html-dynamic
  box.value!.innerHTML = '<span class="spinner"></span>'
  // ok: berite.vue.inner-html-dynamic
  box.value!.textContent = props.html
  // ok: berite.vue.inner-html-dynamic
  box.value!.innerHTML = DOMPurify.sanitize(props.html)
  // ok: berite.vue.inner-html-dynamic
  const copy = box.value!.innerHTML
  // ok: berite.vue.inner-html-dynamic
  box.value!.innerHTML = q
})

// ruleid: berite.vue.inner-html-dynamic
const Item = () => h('li', { innerHTML: props.title })
</script>
