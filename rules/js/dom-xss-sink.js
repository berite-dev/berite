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
