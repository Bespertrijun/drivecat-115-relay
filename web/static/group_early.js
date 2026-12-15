// Runs synchronously in <head> before the page body parses, erasing #i=...&k=...
// from the address bar immediately while keeping strict CSP (script-src 'self').
(function () {
  var hash = window.location && window.location.hash ? window.location.hash : '';
  if (!hash || hash === '#') return;
  try {
    window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search);
    window.__dc115gEarly = { ok: true, fragment: hash.slice(1) };
  } catch (e) {
    // P2-07: replaceState can throw (sandboxed frames, some privacy modes).
    // Still erase the sensitive fragment from the address bar; this leaves a
    // bare '#' and may add a history entry, so it is only the fallback.
    try {
      window.location.hash = '';
      var left = window.location.hash;
      window.__dc115gEarly = !left || left === '#'
        ? { ok: true, fragment: hash.slice(1), fallback: true }
        : { ok: false, fragment: '' };
    } catch (e2) {
      window.__dc115gEarly = { ok: false, fragment: '' };
    }
  }
})();
