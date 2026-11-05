'use client';

// PLANTED BUG (P-OWASP-REACT-RESOURCE-URL-LOCATION-ALIAS, GitLab #1595): the location object is copied to
// a local first, then its query string is parsed and loaded into an iframe. The receiver is bound by
// what was assigned to it (`window.location`), not by its name.
export function EmbedFromLocationAlias() {
  const loc = window.location;
  const embed = new URLSearchParams(loc.search).get("embed") ?? "";
  return <iframe src={embed} title="embed" />;
}
