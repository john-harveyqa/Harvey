"use client";

// PLANTED BUG (P-CLIENT-URL-DOCUMENT-LOCATION-SEARCH, found while working GitLab #1595): `document.location.search` evaluated in the browser.
// One fixture per qualified spelling, so deleting that spelling's arm from injection.yml
// x-client-url-source fails this row.
export function evaluateFromUrl() {
  return eval(decodeURIComponent(document.location.search.slice(1)));
}
