// PLANTED BUG (P-DOM-DOCUMENT-LOCATION-SEARCH, found while working GitLab #1595): `document.location.search` written to innerHTML. One
// fixture per qualified spelling, so deleting that spelling's arm from xss.yml x-dom-source fails this row.
export function renderFromUrl(banner: HTMLElement) {
  banner.innerHTML = decodeURIComponent(document.location.search.slice(1));
}
