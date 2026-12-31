// Runs before the first paint, so the page never flashes the wrong theme.
{
  let saved = null;
  try { saved = localStorage.getItem('gatekeep-theme'); } catch { /* storage may be blocked */ }
  document.documentElement.dataset.theme = saved === 'day' || saved === 'night' ? saved : matchMedia('(prefers-color-scheme: light)').matches ? 'day' : 'night';
}
