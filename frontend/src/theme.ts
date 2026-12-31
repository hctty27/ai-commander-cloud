type Theme = 'system' | 'light' | 'dark'
const KEY = 'ai-commander.dashboard.theme'
export function readTheme(): Theme {
  try {
    const value = localStorage.getItem(KEY)
    if (value === 'light' || value === 'dark') return value
  } catch {}
  return 'system'
}
export function applyTheme(value: Theme, persist: boolean) {
  if (value === 'system') document.documentElement.removeAttribute('data-theme')
  else document.documentElement.dataset.theme = value
  if (persist)
    try {
      if (value === 'system') localStorage.removeItem(KEY)
      else localStorage.setItem(KEY, value)
    } catch {}
}
