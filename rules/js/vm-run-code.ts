// Test cases for berite.js.vm-run-code (opengrep --test). AGPL-3.0, see LICENSE.
import vm from 'vm'

export function order(lines: string) {
  const sandbox = { lines }
  vm.createContext(sandbox)
  // ruleid: berite.js.vm-run-code
  return vm.runInContext('parse(lines)', sandbox, { timeout: 2000 })
}

export function script(src: string) {
  // ruleid: berite.js.vm-run-code
  const s = new vm.Script(src)
  // ok: berite.js.vm-run-code
  const ctx = vm.createContext({})
  // ok: berite.js.vm-run-code
  return other.runInContext(src)
}
