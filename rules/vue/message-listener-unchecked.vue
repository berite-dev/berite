<!-- Test cases for berite.vue.message-listener-unchecked (opengrep --test). AGPL-3.0, see LICENSE. -->
<script setup>
import { onMounted, onUnmounted } from 'vue'
import { useEventListener } from '@vueuse/core'
import { handleWidgetMessage } from './messages'

function onMessage(event) {
  if (event.data.type === 'resize') document.body.style.height = event.data.height + 'px'
}
onMounted(() => {
  // ruleid: berite.vue.message-listener-unchecked
  window.addEventListener('message', onMessage)
  // ok: berite.vue.message-listener-unchecked
  window.addEventListener('message', handleWidgetMessage)
  // ok: berite.vue.message-listener-unchecked
  worker.addEventListener('message', (e) => console.log(e.data))
  // ok: berite.vue.message-listener-unchecked
  socket.onmessage = (e) => console.log(e.data)
  // ok: berite.vue.message-listener-unchecked
  window.addEventListener('message', (e) => {
    if (!isTrustedEvent(e)) return
    apply(e.data)
  })
})
// ruleid: berite.vue.message-listener-unchecked
useEventListener(window, 'message', (e) => apply(e.data))
onUnmounted(() => window.removeEventListener('message', onMessage))
</script>

<script>
export default {
  mounted() {
    // ruleid: berite.vue.message-listener-unchecked
    window.onmessage = (e) => this.apply(e.data)
    // ruleid: berite.vue.message-listener-unchecked
    window.addEventListener('message', this.receive)
  },
  methods: {
    receive(event) {
      this.items.push(event.data)
    },
  },
}
</script>

<script>
const TRUSTED = 'https://widget.example.com'
// ok: berite.vue.message-listener-unchecked
addEventListener('message', (e) => {
  if (e.origin !== TRUSTED) return
  apply(e.data)
})
</script>

<script>
export default {
  mounted() {
    // ok: berite.vue.message-listener-unchecked
    window.addEventListener('message', this.reply)
  },
  methods: {
    reply(event) {
      if (event.source !== this.$refs.frame.contentWindow) return
      this.handle(event.data)
    },
  },
}
</script>
