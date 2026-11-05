// PLANTED BUG (P-DOM-WINDOW-LOCATION-SEARCH, found while working GitLab #1595): `window.location.search` written to innerHTML. One
// fixture per qualified spelling, so deleting that spelling's arm from xss.yml x-dom-source fails this row.
export function renderFromUrl(banner: HTMLElement) {
  banner.innerHTML = decodeURIComponent(window.location.search.slice(1));
}
