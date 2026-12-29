// The theme switch: system (no attribute), light or dark, kept in this browser only
import { ref } from 'vue'

export const THEMES = ['system', 'light', 'dark']
const saved = localStorage.getItem('berite.theme')
export const theme = ref(THEMES.includes(saved) ? saved : 'system')

export function applyTheme(t) {
  const root = document.documentElement
  if (t === 'system') delete root.dataset.theme
  else root.dataset.theme = t
  // the browser chrome follows too: forced, only that theme's meta applies; system, each keeps its media query
  document.querySelector('meta[name="color-scheme"]').content = t === 'system' ? 'dark light' : t
  for (const m of document.querySelectorAll('meta[name="theme-color"]')) {
    m.dataset.media ??= m.media
    m.media = t === 'system' ? m.dataset.media : m.dataset.media.includes(t) ? 'all' : 'not all'
  }
}
