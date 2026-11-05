'use client';

// TRUE NEGATIVE (N-OWASP-REACT-RESOURCE-URL-ALIAS-NOT-LOCATION, GitLab #1595): locals with the SAME
// names and shapes as the alias arms (`loc.search`, `r.query.x`, a destructured `search` and `query`,
// a `new URL(href)`) that come from a widget store and a constant, never from the page address. The
// alias arms bind what was assigned, so none of these may fire.
interface WidgetStore {
  search: string;
  query: { embed: string };
}
declare function loadWidgetStore(): WidgetStore;

export function StoreEmbeds() {
  const loc = loadWidgetStore();
  const r = loadWidgetStore();
  const { search } = loadWidgetStore();
  const { query } = loadWidgetStore();
  const href = "https://widgets.example.com/chart?embed=https://widgets.example.com/c";
  return (
    <>
      <iframe src={new URLSearchParams(loc.search).get("embed") ?? ""} title="a" />
      <iframe src={r.query.embed} title="b" />
      <iframe src={new URLSearchParams(search).get("embed") ?? ""} title="c" />
      <iframe src={query.embed} title="d" />
      <iframe src={new URL(href).searchParams.get("embed") ?? ""} title="e" />
    </>
  );
}

export function StoreParamEmbed(store: WidgetStore, link: { href: string }) {
  const { href } = link;
  return (
    <>
      <iframe src={new URLSearchParams(store.search).get("embed") ?? ""} title="f" />
      <iframe src={new URL(href).searchParams.get("embed") ?? ""} title="g" />
    </>
  );
}
