// PLANTED BUG (P-DOM-WINDOW-LOCATION-HASH, found while working GitLab #1595): the URL fragment, read as
// `window.location.hash`, written to innerHTML. The fragment never reaches the server, so this DOM XSS
// is invisible to any server-side check. Before the fix the shared DOM source matched only the bare
// `location.hash` spelling, and this qualified one, the commoner in real code, was silent.
export function renderAnnouncement(banner: HTMLElement) {
  const message = decodeURIComponent(window.location.hash.slice(1));
  banner.innerHTML = `<p class="announcement">${message}</p>`;
}
