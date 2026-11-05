"use client";

// PLANTED BUG (P-CLIENT-URL-WINDOW-LOCATION-HASH, found while working GitLab #1595): `window.location.hash` evaluated in the browser.
// One fixture per qualified spelling, so deleting that spelling's arm from injection.yml
// x-client-url-source fails this row.
export function evaluateFromUrl() {
  return eval(decodeURIComponent(window.location.hash.slice(1)));
}
