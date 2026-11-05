'use client';

// PLANTED BUG (P-OWASP-REACT-RESOURCE-URL-LOCATION-PARAM, GitLab #1595): a helper receives the page's
// `Location` as a typed parameter and loads its query parameter into an iframe. The parameter is bound by
// its `Location` annotation, not by its name.
export function embedFor(current: Location) {
  const embed = new URLSearchParams(current.search).get("embed") ?? "";
  return <iframe src={embed} title="embed" />;
}

export function EmbedHere() {
  return embedFor(window.location);
}
