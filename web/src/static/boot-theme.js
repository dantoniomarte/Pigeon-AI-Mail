// Paint the stored/system theme before first render (no flash of the wrong
// theme).
//
// A file, not an inline block: the webmail CSP only allows same-origin scripts
// (Gitea #133). Vite copies this directory into `dist/` verbatim, so the page
// loads it as `/boot-theme.js`.
(function () {
  try {
    var stored = localStorage.getItem('pigeon_theme');
    var theme =
      stored === 'light' || stored === 'dark'
        ? stored
        : window.matchMedia('(prefers-color-scheme: dark)').matches
          ? 'dark'
          : 'light';
    document.documentElement.dataset.theme = theme;
  } catch (error) {
    document.documentElement.dataset.theme = 'light';
  }
})();
