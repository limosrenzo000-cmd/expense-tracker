if ('serviceWorker' in navigator) addEventListener('load', () => navigator.serviceWorker.register('/sw.js').catch(() => {}));
let deferred;
addEventListener('beforeinstallprompt', e => {
  e.preventDefault(); deferred = e;
  document.querySelectorAll('.install').forEach(b => b.style.display = '');
});
document.addEventListener('click', e => {
  const b = e.target.closest('.install');
  if (!b || !deferred) return;
  deferred.prompt(); deferred = null; b.style.display = 'none';
});
try {
  if (location.pathname !== '/admin.html' && !sessionStorage.getItem('v')) {
    let id = localStorage.getItem('vid');
    if (!id) { id = Math.random().toString(36).slice(2, 12) + Date.now().toString(36); localStorage.setItem('vid', id); }
    sessionStorage.setItem('v', '1');
    fetch('/api/visit', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id }) }).catch(() => {});
  }
} catch (e) {}
