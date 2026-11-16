// Test cases for berite.js.xxe-entity-expansion (opengrep --test). AGPL-3.0, see LICENSE.
const libxml = require('libxmljs2')

function load(data) {
  // ruleid: berite.js.xxe-entity-expansion
  const doc = libxml.parseXml(data, { noblanks: true, noent: true, nocdata: true })
  // ruleid: berite.js.xxe-entity-expansion
  const doc2 = libxml.parseXmlString(data, { dtdload: true })
  // ok: berite.js.xxe-entity-expansion
  const doc3 = libxml.parseXml(data, { noblanks: true })
  // ok: berite.js.xxe-entity-expansion
  const doc4 = libxml.parseXml(data)
  return [doc, doc2, doc3, doc4]
}
