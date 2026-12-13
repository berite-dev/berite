// Test cases for berite.js.shell-command-built (opengrep --test). AGPL-3.0, see LICENSE.
import { execSync } from 'child_process'
import * as child from 'node:child_process'
const { exec } = require('child_process')

export function thumbnail(file: string) {
  // ruleid: berite.js.shell-command-built
  exec('unzip ' + file)
  // ruleid: berite.js.shell-command-built
  execSync(`convert ${file} -resize 64x64 thumb.png`)
  // ruleid: berite.js.shell-command-built
  child.exec('tar xzf ' + file)
  // ruleid: berite.js.shell-command-built
  child.exec(['rm', '-rf', file].join(' '))
  // ok: berite.js.shell-command-built
  child.exec('uptime')
  // ok: berite.js.shell-command-built
  child.execFile('convert', [file, 'thumb.png'])
  // ok: berite.js.shell-command-built
  child.exec('ls ' + '-la')
}

// request data is command-injection's finding; a value from elsewhere in the same handler is still this rule's
export async function convert(formData: FormData) {
  'use server'
  const preset: string = config.preset
  // ok: berite.js.shell-command-built
  exec('convert ' + formData.get('name'))
  // ruleid: berite.js.shell-command-built
  exec('convert ' + preset)
}
