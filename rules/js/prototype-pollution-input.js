// Test cases for berite.js.prototype-pollution-input (opengrep --test). AGPL-3.0, see LICENSE.
const _ = require('lodash')

app.post('/settings', (req, res) => {
  // ruleid: berite.js.prototype-pollution-input
  _.merge(settings, req.body)
  // ruleid: berite.js.prototype-pollution-input
  _.defaultsDeep({}, req.body.prefs, defaults)
  // ruleid: berite.js.prototype-pollution-input
  _.set(config, req.body.path, req.body.value)
  const { section, key, value } = req.body
  // ruleid: berite.js.prototype-pollution-input
  store[section][key] = value
  // ok: berite.js.prototype-pollution-input
  _.merge(settings, { theme: String(req.body.theme) })
  // ok: berite.js.prototype-pollution-input
  _.set(config, 'ui.theme', req.body.value)
  // ok: berite.js.prototype-pollution-input
  store.ui[key2] = req.body.value
  res.json(settings)
})
