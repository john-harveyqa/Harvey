declare const cms: { get(slug: string, done: (article: { body: string }) => void): void };
declare function exec(cmd: string): void;

// BENIGN TWIN (N-CMD-CMS-CALLBACK, GitLab #1640): `cms.get("slug", (article) => ...)` has a string first
// argument and a callback like a route does, but the receiver is a content client, not an app or router,
// and the path is not a route path. `article.body` must not become a request source.
cms.get("slug", (article) => {
  const a = 1;
  exec(`render ${article.body}`);
});
