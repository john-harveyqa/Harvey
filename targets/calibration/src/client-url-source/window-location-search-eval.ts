"use client";

// PLANTED BUG (P-CLIENT-URL-WINDOW-LOCATION-SEARCH, found while working GitLab #1595): the query string,
// read as `window.location.search` through a locally built URLSearchParams, evaluated in the browser.
// The client URL source matched only the bare `location.search` spelling, so this was silent.
export function evaluateFormulaFromUrl() {
  const formula = new URLSearchParams(window.location.search).get("formula") ?? "0";
  return eval(formula);
}
