(() => {
  const key = 'pyhunter-color-theme';
  let initial = 'light';
  try {
    initial = localStorage.getItem(key) || 'light';
  } catch (_) {}
  document.documentElement.dataset.theme = initial;

  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'theme-toggle';
  button.innerHTML = '<span class="theme-symbol" aria-hidden="true">◐</span><span class="theme-label"></span>';
  button.addEventListener('click', () => setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'));

  const sideBottom = document.querySelector('.side-bottom');
  const authWrap = document.querySelector('.auth-wrap');
  if (sideBottom) sideBottom.prepend(button);
  else if (authWrap) {
    button.classList.add('auth-theme');
    authWrap.prepend(button);
  }

  function setTheme(theme) {
    document.documentElement.dataset.theme = theme;
    button.querySelector('.theme-label').textContent = theme === 'dark' ? 'Light mode' : 'Dark mode';
    button.setAttribute('aria-label', `Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`);
    button.setAttribute('aria-pressed', String(theme === 'dark'));
    try { localStorage.setItem(key, theme); } catch (_) {}
  }
  setTheme(initial);
})();
