'use client';

// TRUE NEGATIVE (N-OWASP-REACT-RESOURCE-URL-BINDING-CROSS-NAMED, GitLab #1755): reads named like the
// page-address names but bound to something else. (1) `search` is destructured from the location while
// `hash` comes from a settings store: the read must be the name the destructure bound, not any
// `search`/`hash`. (2) `query` destructured from a variable that is not `useRouter()`. (3) A
// `Location`-named key whose props type is not `Location`, and a store key beside a `Location` key.
declare const settings: Map<string, string>;
interface WidgetStore {
  search: string;
  query: { embed: string };
}
declare function loadWidgetStore(): WidgetStore;

export function SettingsNamedHash() {
  const { pathname, search } = window.location;
  void pathname;
  void search;
  const hash = settings.get("dashboardUrl") ?? "";
  return <iframe src={hash} title="a" />;
}

export function StoreQueryInTwoSteps() {
  const nav = loadWidgetStore();
  const { query } = nav;
  return <iframe src={query.embed} title="b" />;
}

export function StoreKeyNamedLoc({ loc }: { loc: WidgetStore }) {
  return <iframe src={new URLSearchParams(loc.search).get("embed") ?? ""} title="c" />;
}

export function StoreKeyBesideLocation({ store, where }: { store: WidgetStore; where: Location }) {
  return <iframe src={new URLSearchParams(store.search).get("embed") ?? ""} title={where.pathname} />;
}
