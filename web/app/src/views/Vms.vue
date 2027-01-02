<script setup>
import { ref, computed, onMounted } from 'vue'
import { may, send, api, getJson, usePoll, stateWord, isLive } from '../api.js'
import { when, plural, vmText, vmFindings, restartText, focusId } from '../format.js'
import CopyLine from '../components/CopyLine.vue'

const vms = ref(null) // null = loading
const windows = ref(false) // Berite takes reports of Windows VMs
const error = ref('')
const live = ref('')

async function load() {
  error.value = ''
  try {
    await read()
    kick()
  } catch (e) {
    if (e.status !== 401) error.value = `Couldn't load the VMs: ${e.message}.`
  }
}
async function read() { ({ vms: vms.value, windows: windows.value } = await getJson('/v1/vms')) }
const kick = usePoll(read, () => vms.value?.some((v) => v.status && isLive(v)))
onMounted(load)
const silent = computed(() => vms.value?.filter((v) => v.stale).length ?? 0)

// the answer to adding one is the only time its token is shown
const name = ref('')
const adding = ref(false)
const addError = ref('')
const made = ref(null) // {name, token}
const on = ref('linux')
const origin = location.origin
const folder = 'C:\\ProgramData\\Berite'
const commands = computed(() => (on.value === 'linux' ? [
  ['stores the token', `sudo sh -c 'umask 077; printf "BERITE_URL=%s\\nBERITE_TOKEN=%s\\n" ${origin} ${made.value.token} > /etc/berite-vm.conf'`],
  ['installs the script', `sudo curl -fsSo /usr/local/bin/berite-vm-report ${origin}/app/vm-report.sh && sudo chmod 755 /usr/local/bin/berite-vm-report`],
  ['sends a report every day', "echo '17 5 * * * root /usr/local/bin/berite-vm-report' | sudo tee /etc/cron.d/berite-vm"],
  ['sends the first report', 'sudo /usr/local/bin/berite-vm-report'],
] : [
  // the groups by number: their names are translated
  ['makes a folder only Administrators can open', `mkdir ${folder}; icacls ${folder} /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'`],
  ['stores the token', `Set-Content ${folder}\\vm.json '{"url":"${origin}","token":"${made.value.token}"}'`],
  ['installs the script', `Invoke-WebRequest -UseBasicParsing ${origin}/app/vm-report.ps1 -OutFile ${folder}\\vm-report.ps1`],
  ['sends a report every day', `schtasks /create /tn "Berite VM report" /sc daily /st 05:17 /ru SYSTEM /f /tr "powershell -NoProfile -ExecutionPolicy Bypass -File ${folder}\\vm-report.ps1"`],
  ['sends the first report', `powershell -NoProfile -ExecutionPolicy Bypass -File ${folder}\\vm-report.ps1`],
]))
async function add() {
  if (!name.value.trim() || adding.value) return
  adding.value = true
  addError.value = ''
  try {
    made.value = await (await send('POST', '/v1/vms', { name: name.value.trim() })).json()
    name.value = ''
    focusId('setup-h')
    await load()
  } catch (e) {
    if (e.status !== 401) addError.value = `Couldn't add the VM: ${e.message}.`
  } finally { adding.value = false }
}

const open = ref(0) // the VM whose removal is asked about
const busy = ref(false)
const rowError = ref('')
function ask(v) {
  open.value = v.id
  rowError.value = ''
  focusId(`rm-cancel-${v.id}`) // the safe choice
}
function close() {
  focusId(`remove-${open.value}`)
  open.value = 0
}
async function remove(v) {
  if (busy.value) return
  busy.value = true
  rowError.value = ''
  try {
    await api(`/v1/vms/${v.id}`, { method: 'DELETE' })
    vms.value = vms.value.filter((x) => x.id !== v.id)
    if (made.value?.id === v.id) made.value = null
    open.value = 0
    live.value = `Removed ${v.name}. Its open findings are marked fixed.`
    focusId('main')
  } catch (e) {
    if (e.status !== 401) rowError.value = `Couldn't remove ${v.name}: ${e.message}.`
  } finally { busy.value = false }
}
</script>

<template>
  <div>
    <div class="title-row">
      <div>
        <h1>VMs</h1>
        <p class="sub">
          <template v-if="vms">{{ vms.length ? `${plural(vms.length, 'VM')}${silent ? `, ${silent} without a recent report` : ''}.` : 'No VMs yet.' }} Each VM reports its packages or updates once a day; Berite never logs in to it.</template>
          <span v-else-if="!error" class="skel" />
        </p>
      </div>
      <form v-if="may('admin')" class="start" @submit.prevent="add">
        <label for="vm-name">Name of the VM</label>
        <input id="vm-name" v-model="name" name="name" class="input mono" maxlength="63" autocomplete="off" autocapitalize="none" spellcheck="false" required
          aria-describedby="vm-name-hint vm-add-error" :aria-invalid="addError ? 'true' : null">
        <button class="btn primary" type="submit" :aria-disabled="adding">{{ adding ? 'Adding…' : 'Add VM' }}</button>
        <p id="vm-name-hint" class="hint">Such as <code>web-1</code>. It can’t be changed later.</p>
        <p id="vm-add-error" class="field-error" role="alert">{{ addError }}</p>
      </form>
    </div>

    <p class="live" aria-live="polite">{{ live }}</p>

    <section v-if="made" class="panel setup" aria-labelledby="setup-h">
      <h2 id="setup-h" tabindex="-1">Set up {{ made.name }}</h2>
      <fieldset v-if="windows">
        <legend>The VM runs</legend>
        <label class="radio"><input v-model="on" type="radio" name="on" value="linux"> Linux</label>
        <label class="radio"><input v-model="on" type="radio" name="on" value="windows"> Windows</label>
      </fieldset>
      <p>Run these on the VM<template v-if="on === 'windows'">, in PowerShell as an Administrator</template>. Its token is in them and is shown only now; it can send this VM’s report and nothing else.</p>
      <CopyLine v-for="[what, line] in commands" :key="what + on" :name="`the command that ${what}`" :text="line" />
      <button class="btn" type="button" @click="made = null">Done</button>
    </section>

    <p v-if="error" class="banner" role="alert">{{ error }} <button class="link" type="button" @click="load">Retry</button></p>

    <div v-else-if="vms && !vms.length" class="panel empty">
      <strong>{{ may('admin') ? 'Add your first VM' : 'No VMs yet' }}</strong>
      <p v-if="may('admin')">Give it a name above. Berite then shows the commands that set it up.</p>
      <p v-else>An Admin adds the first one.</p>
    </div>

    <div v-else class="list panel">
      <table class="repos">
        <caption class="sr-only">VMs by name.</caption>
        <thead>
          <tr>
            <th scope="col">VM</th>
            <th scope="col" class="c-dir">Last report</th>
            <th scope="col">Open findings</th>
            <th v-if="may('lead')" scope="col"><span class="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody v-if="!vms">
          <tr v-for="i in 3" :key="i"><td colspan="4"><span class="skel" /></td></tr>
        </tbody>
        <tbody v-else>
          <template v-for="v in vms" :key="v.id">
            <tr :class="{ 'is-selected': open === v.id }">
              <td>
                <span class="name mono">{{ v.name }}</span>
                <span v-if="v.report" class="sub">{{ vmText(v.report) }}</span>
                <strong v-if="v.report?.reboot" class="sub warn">{{ restartText(v.report) }}</strong>
                <span class="sub phone">{{ v.reported_at ? `Last report ${when(v.reported_at)}` : 'No report yet' }}</span>
                <strong v-if="v.stale" class="sub warn">No report for two days. The findings may be out of date.</strong>
              </td>
              <td class="c-dir">
                <template v-if="v.scan_id">
                  <span class="mono">{{ when(v.reported_at) }}</span>
                  <span class="sub"><RouterLink :to="`/scans/${v.scan_id}`">Scan {{ v.scan_id }}</RouterLink> <span class="state" :class="`st-${v.status}`">{{ stateWord(v) }}</span></span>
                </template>
                <span v-else class="muted">None yet</span>
              </td>
              <td>{{ v.scan_id ? vmFindings(v.findings) : '–' }}</td>
              <td v-if="may('lead')" class="actions">
                <button :id="`remove-${v.id}`" class="btn" type="button" :aria-expanded="open === v.id" @click="open === v.id ? close() : ask(v)">Remove<span class="sr-only"> {{ v.name }}</span></button>
              </td>
            </tr>
            <tr v-if="open === v.id" class="rowform-row">
              <td colspan="4">
                <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- Esc on a button inside bubbles up here; this element takes no focus -->
                <div class="rowform confirm" role="group" :aria-labelledby="`rm-q-${v.id}`" @keydown.esc="close">
                  <p :id="`rm-q-${v.id}`">Remove <span class="mono">{{ v.name }}</span> from Berite? Its token stops working and its open findings are marked fixed.</p>
                  <button class="btn danger" type="button" :aria-disabled="busy" @click="remove(v)">{{ busy ? 'Removing…' : 'Remove' }}</button>
                  <button :id="`rm-cancel-${v.id}`" class="btn" type="button" @click="close">Cancel</button>
                  <p class="field-error" role="alert">{{ rowError }}</p>
                </div>
              </td>
            </tr>
          </template>
        </tbody>
      </table>
    </div>
  </div>
</template>
