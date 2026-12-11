<!-- Test cases for berite.vue.dynamic-template (opengrep --test). AGPL-3.0, see LICENSE. -->
<script>
import { createApp, defineComponent } from 'vue'

export function mountGreeting(el, name) {
  createApp({
    // ruleid: berite.vue.dynamic-template
    template: `<p>Hello ${name}</p>`,
  }).mount(el)
}

export const Notice = defineComponent({
  props: ['text'],
  // ruleid: berite.vue.dynamic-template
  template: '<div class="notice">' + window.noticeHtml + '</div>',
})

export const Safe = defineComponent({
  props: ['name'],
  // ok: berite.vue.dynamic-template
  template: '<p>Hello {{ name }}</p>',
})

export const Sized = defineComponent({
  // ok: berite.vue.dynamic-template
  template: `<div :style="{ width: '${MAX_WIDTH}px' }"><slot /></div>`,
})
</script>
