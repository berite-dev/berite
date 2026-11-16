// Test cases for berite.js.prototype-pollution-merge (opengrep --test). AGPL-3.0, see LICENSE.
function merge (target, source) {
  for (const key in source) {
    if (typeof source[key] === 'object') {
      if (!target[key]) target[key] = {}
      // ruleid: berite.js.prototype-pollution-merge
      merge(target[key], source[key])
    } else {
      target[key] = source[key]
    }
  }
  return target
}

const assignPath = function (obj, src) {
  Object.keys(src).forEach((k) => {
    // ruleid: berite.js.prototype-pollution-merge
    obj[k][src[k].name] = src[k].value
  })
}

function safeMerge (target, source) {
  for (const key in source) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue
    if (typeof source[key] === 'object') {
      // ok: berite.js.prototype-pollution-merge
      safeMerge(target[key], source[key])
    } else {
      target[key] = source[key]
    }
  }
}

function shallow (target, source) {
  for (const key in source) {
    // ok: berite.js.prototype-pollution-merge
    target[key] = source[key]
  }
}

function cloneUniforms (src) {
  const dst = {}
  for (const u in src) {
    dst[u] = {}
    for (const p in src[u]) {
      const value = src[u][p]
      // ok: berite.js.prototype-pollution-merge
      dst[u][p] = value.clone()
    }
  }
  return dst
}

function walk (node, cb) {
  for (const id in node.children) {
    // ok: berite.js.prototype-pollution-merge
    walk(node.children[id], cb)
  }
}
