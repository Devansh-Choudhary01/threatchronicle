// Apply the stored or system theme before the page paints.
try {
  const stored = localStorage.getItem('tc-theme')
  document.documentElement.dataset.theme = stored === 'light' || stored === 'dark'
    ? stored
    : (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')
} catch {
  document.documentElement.dataset.theme = 'dark'
}
