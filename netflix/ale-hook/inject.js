// Isolated-world injector: loads hook.js into the page's MAIN world.
// Used only by manifest-fallback.json (when "world": "MAIN" is unavailable).
(() => {
  try {
    const url = (typeof browser !== 'undefined' && browser.runtime)
      ? browser.runtime.getURL('hook.js')
      : chrome.runtime.getURL('hook.js');
    const s = document.createElement('script');
    s.src = url;
    s.onload = () => s.remove();
    (document.head || document.documentElement).appendChild(s);
  } catch (e) {
    console.warn('[ALE-HOOK] inject failed', e);
  }
})();
