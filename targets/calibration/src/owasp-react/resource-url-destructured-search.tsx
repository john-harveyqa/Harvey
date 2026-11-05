'use client';

// PLANTED BUG (P-OWASP-REACT-RESOURCE-URL-DESTRUCTURED-SEARCH, GitLab #1595): `search` destructured out of
// `window.location` beside another field, parsed, and loaded into a script tag.
export function ScriptFromDestructuredSearch() {
  const { pathname, search } = window.location;
  void pathname;
  const lib = new URLSearchParams(search).get("lib") ?? "";
  return <script src={lib} />;
}
