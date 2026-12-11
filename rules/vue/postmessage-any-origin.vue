<!-- Test cases for berite.vue.postmessage-any-origin (opengrep --test). AGPL-3.0, see LICENSE. -->
<script setup>
function send(user) {
  // ruleid: berite.vue.postmessage-any-origin
  window.parent.postMessage({ type: 'login', token: user.token }, '*')
  // ruleid: berite.vue.postmessage-any-origin
  window.opener.postMessage(
    { type: 'done', email: user.email },
    "*"
  )
  // ok: berite.vue.postmessage-any-origin
  window.parent.postMessage({ type: 'login' }, 'https://app.example.com')
  // ok: berite.vue.postmessage-any-origin
  worker.postMessage({ items: '*' })
}
</script>
