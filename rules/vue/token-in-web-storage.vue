<!-- Test cases for berite.vue.token-in-web-storage (opengrep --test). AGPL-3.0, see LICENSE. -->
<script setup lang="ts">
import { useLocalStorage } from '@vueuse/core'

const TOKEN_KEY = 'app.session'

async function login(form: { user: string; pass: string }) {
  const { data } = await api.post('/login', form)
  // ruleid: berite.vue.token-in-web-storage
  localStorage.setItem('access_token', data.accessToken)
  // ruleid: berite.vue.token-in-web-storage
  sessionStorage.setItem("jwt", data.jwt)
  // ruleid: berite.vue.token-in-web-storage
  localStorage['refreshToken'] = data.refreshToken
  // ruleid: berite.vue.token-in-web-storage
  localStorage.setItem(TOKEN_KEY, data.accessToken)
  // ruleid: berite.vue.token-in-web-storage
  localStorage.authToken = data.accessToken
  // ok: berite.vue.token-in-web-storage
  localStorage.setItem('token_expires_at', String(data.expiresAt))
  // ok: berite.vue.token-in-web-storage
  localStorage.setItem('theme', 'dark')
  // ok: berite.vue.token-in-web-storage
  const saved = localStorage.getItem('access_token')
  // ok: berite.vue.token-in-web-storage
  localStorage.removeItem('access_token')
}

// ruleid: berite.vue.token-in-web-storage
const token = useLocalStorage('auth', '')
// ok: berite.vue.token-in-web-storage
const lang = useLocalStorage('lang', 'en')
</script>
