'use client';

// PLANTED BUG (P-OWASP-REACT-RESOURCE-URL-LOCATION-PROPS, GitLab #1755): the page's `Location` arrives as
// a key of a destructured props object and its query parameter is loaded into an iframe. The key is bound
// by its `Location` annotation in the props type, not by its name; the second component reads `hash` off
// the `Location` key of a two-key props object, beside a store key that is not the page address.
interface WidgetStore {
  search: string;
}

export function EmbedFromLocationProp({ loc }: { loc: Location }) {
  return <iframe src={new URLSearchParams(loc.search).get("embed") ?? ""} title="embed" />;
}

export function EmbedFromLocationBesideStore({ store, where }: { store: WidgetStore; where: Location }) {
  return <iframe src={new URLSearchParams(where.hash).get("embed") ?? ""} title={store.search} />;
}
