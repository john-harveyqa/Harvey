// OWASP React Security CS (merged, PR #2196), Server-Side Rendering Security: "JSON State
// Serialization", the string-built spelling: a hand-rolled SSR shell that embeds the hydration state
// in an inline script with a template literal instead of through a JSX element.

import type { AppState } from "./app-state";

export function renderShell(appHtml: string, state: AppState): string {
  return `<!doctype html><html><body><div id="root">${appHtml}</div><script>window.__STATE__ = ${JSON.stringify(state)}</script></body></html>`;
}
