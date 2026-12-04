// Light or dark theme: the saved choice, else the OS colour scheme.
// shadcn's dark variant keys off the .dark class on <html>.
const KEY = 'theme'
const os = matchMedia('(prefers-color-scheme: dark)')
const listeners = new Set<() => void>()

// Reading or writing localStorage throws when the browser blocks storage;
// the choice then lasts until the page is reloaded.
let choice = (() => {
  try {
    return localStorage.getItem(KEY)
  } catch {
    return null
  }
})()

export const isDark = () => (choice ?? (os.matches ? 'dark' : 'light')) === 'dark'

export function applyTheme() {
  document.documentElement.classList.toggle('dark', isDark())
  listeners.forEach((l) => l())
}

export function toggleTheme() {
  choice = isDark() ? 'light' : 'dark'
  try {
    localStorage.setItem(KEY, choice)
  } catch {
    // storage is blocked
  }
  applyTheme()
}

export function subscribeTheme(listener: () => void) {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

os.addEventListener('change', applyTheme)
