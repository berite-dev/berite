// Accessibility lint for the Vue templates only: the plugin's recommended rules, no style or formatting rules.
import vueA11y from 'eslint-plugin-vuejs-accessibility'

// ESLint reads no directives from template HTML comments (eslint-plugin-vue does that), so this honours one form:
// <!-- eslint-disable-next-line <rule>[, <rule>] -- <reason> --> right above the reported line; the reason is required.
// shortcut: no ranges and no unused-directive report, switch to eslint-plugin-vue's comment-directive if those are needed
const DISABLE = /^\s*<!-- eslint-disable-next-line ([\w/,\s-]+?) -- \S.*-->\s*$/
const sources = new Map()
const templateDisables = {
  preprocess(text, filename) {
    sources.set(filename, text.split('\n'))
    return [text]
  },
  postprocess([messages], filename) {
    const lines = sources.get(filename)
    sources.delete(filename)
    return messages.filter((m) => {
      const rules = DISABLE.exec(lines[m.line - 2] ?? '')?.[1].split(',').map((r) => r.trim())
      return !(m.ruleId && rules?.includes(m.ruleId))
    })
  },
}

export default [
  ...vueA11y.configs['flat/recommended'],
  {
    files: ['**/*.vue'],
    processor: templateDisables,
    rules: {
      // a label is tied to its control by for/id or by nesting; the default asks for both at once
      'vuejs-accessibility/label-has-for': ['error', { required: { some: ['nesting', 'id'] } }],
    },
  },
]
