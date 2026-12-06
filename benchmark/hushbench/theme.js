(() => {
  const root = document.documentElement;
  const key = 'hushfang-theme';
  const system = window.matchMedia('(prefers-color-scheme: dark)');
  function apply(value) {
    if (value === 'dark' || value === 'light') root.dataset.theme = value;
    else delete root.dataset.theme;
  }
  try { apply(localStorage.getItem(key)); } catch { /* Storage is optional. */ }
  document.addEventListener('DOMContentLoaded', () => {
    const button = document.querySelector('.theme-toggle');
    function isDark() {
      return root.dataset.theme ? root.dataset.theme === 'dark' : system.matches;
    }
    function sync() {
      button.setAttribute('aria-pressed', String(isDark()));
      button.title = isDark() ? 'Switch to light theme' : 'Switch to dark theme';
    }
    button.addEventListener('click', () => {
      const value = isDark() ? 'light' : 'dark';
      apply(value);
      try { localStorage.setItem(key, value); } catch { /* Keep the choice for this page. */ }
      sync();
    });
    system.addEventListener('change', sync);
    window.addEventListener('storage', event => {
      if (event.key === key || event.key === null) { apply(event.newValue); sync(); }
    });
    window.addEventListener('pageshow', () => {
      try { apply(localStorage.getItem(key)); } catch { /* Storage is optional. */ }
      sync();
    });
    sync();
    button.hidden = false;
  });
})();
