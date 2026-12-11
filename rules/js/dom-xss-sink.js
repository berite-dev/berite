// Test cases for berite.js.dom-xss-sink (opengrep --test). AGPL-3.0, see LICENSE.
function show(el, comment, pct) {
  const params = new URLSearchParams(location.search)
  const name = params.get('name')
  // ruleid: berite.js.dom-xss-sink
  el.innerHTML = '<p>Hello ' + name + '</p>'
  // ruleid: berite.js.dom-xss-sink
  document.getElementById('out').outerHTML = decodeURIComponent(window.location.hash.slice(1))
  // ruleid: berite.js.dom-xss-sink
  el.insertAdjacentHTML('beforeend', `<li>${document.referrer}</li>`)
  // ruleid: berite.js.dom-xss-sink
  document.write(location.hash.slice(1))
  // ok: berite.js.dom-xss-sink
  el.innerHTML = ''
  // ok: berite.js.dom-xss-sink
  el.innerHTML = DOMPurify.sanitize(name)
  // ok: berite.js.dom-xss-sink
  el.textContent = name
  // no browser source: a value of unknown origin (static text built in code), and a label built from a number
  // ok: berite.js.dom-xss-sink
  el.innerHTML = '<p>' + comment + '</p>'
  // ok: berite.js.dom-xss-sink
  el.innerHTML = 'Loaded ' + pct.toFixed(0) + '%'
}

window.addEventListener('message', (e) => {
  // ruleid: berite.js.dom-xss-sink
  document.getElementById('chat').innerHTML = e.data.text
})

// Vue: the route's query, params and hash, VueUse's URL params, a render function's innerHTML
export default {
  mounted() {
    // ruleid: berite.js.dom-xss-sink
    this.$refs.box.innerHTML = this.$route.query.note
    const title = this.$route.params.title
    // ruleid: berite.js.dom-xss-sink
    this.$refs.box.innerHTML = '<h1>' + title + '</h1>'
    // ok: berite.js.dom-xss-sink
    this.$refs.box.innerHTML = this.$route.meta.banner
  },
  render() {
    // ruleid: berite.js.dom-xss-sink
    return h('div', { innerHTML: this.$route.query.msg })
  },
}

function setup(box, router) {
  const route = useRoute()
  const params = useUrlSearchParams('history')
  // ruleid: berite.js.dom-xss-sink
  box.innerHTML = route.hash
  // ruleid: berite.js.dom-xss-sink
  box.innerHTML = params.q
  // ruleid: berite.js.dom-xss-sink
  box.innerHTML = router.currentRoute.value.fullPath
  // ruleid: berite.js.dom-xss-sink
  box.innerHTML = useRoute().query.q
  // ok: berite.js.dom-xss-sink
  box.innerHTML = route.name
  // ok: berite.js.dom-xss-sink
  return h('div', { innerHTML: route.meta.html })
}
