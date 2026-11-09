declare const cache: { get(key: string, done: (item: { body: string }) => void): void };
declare function exec(cmd: string): void;

// BENIGN TWIN (N-CMD-CACHE-GET-CALLBACK, GitLab #1640): a string key and a callback, as in a route
// registration, on a receiver that is a cache and a key that is not a route path.
cache.get("k", (item) => {
  const a = 1;
  exec(`echo ${item.body}`);
});
