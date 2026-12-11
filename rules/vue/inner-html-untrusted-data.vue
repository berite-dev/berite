<!-- Test cases for berite.vue.inner-html-untrusted-data (opengrep --test). AGPL-3.0, see LICENSE. -->
<template>
  <div ref="box"></div>
</template>

<script>
export default {
  mounted() {
    // the URL, the route and a message are berite.js.dom-xss-sink's: one finding per bug
    // ok: berite.vue.inner-html-untrusted-data
    this.$refs.box.innerHTML = this.$route.query.note
    // ok: berite.vue.inner-html-untrusted-data
    document.getElementById('out').insertAdjacentHTML('beforeend', '<p>' + location.hash + '</p>')
    window.addEventListener('message', (event) => {
      // ok: berite.vue.inner-html-untrusted-data
      this.$refs.box.innerHTML = event.data.html
    })
    const title = this.$route.params.title
    // ok: berite.vue.inner-html-untrusted-data
    this.$refs.box.innerHTML = '<h1>' + title + '</h1>'
  },
  async load() {
    const res = await fetch('/api/page')
    // ruleid: berite.vue.inner-html-untrusted-data
    this.$refs.box.innerHTML = await res.text()
    const response = await axios.get('/api/comment')
    const body = response.data
    // ruleid: berite.vue.inner-html-untrusted-data
    this.$refs.box.innerHTML = '<div>' + body + '</div>'
    // ok: berite.vue.inner-html-untrusted-data
    this.$refs.box.innerHTML = DOMPurify.sanitize(await res.text())
    // ok: berite.vue.inner-html-untrusted-data
    this.$refs.box.textContent = response.data
    // ok: berite.vue.inner-html-untrusted-data
    this.$refs.box.innerHTML = '<p>Loading</p>'
  },
  render() {
    // ruleid: berite.vue.inner-html-untrusted-data
    return h('div', { innerHTML: this.response.data })
  },
}
</script>
