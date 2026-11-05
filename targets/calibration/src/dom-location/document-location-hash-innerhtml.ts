// PLANTED BUG (P-DOM-DOCUMENT-LOCATION-HASH, found while working GitLab #1595): `document.location.hash` written to innerHTML. One
// fixture per qualified spelling, so deleting that spelling's arm from xss.yml x-dom-source fails this row.
export function renderFromUrl(banner: HTMLElement) {
  banner.innerHTML = decodeURIComponent(document.location.hash.slice(1));
}
