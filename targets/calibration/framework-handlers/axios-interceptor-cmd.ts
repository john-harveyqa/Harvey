declare const axios: { interceptors: { request: { use(fn: (config: { headers: Record<string, string> }) => unknown): void } } };
declare function exec(cmd: string): void;

// BENIGN TWIN (N-CMD-AXIOS-INTERCEPTOR, GitLab #1640): a path-less `.use(callback)` has the shape of Koa
// middleware, but the receiver is `axios.interceptors.request`, and `config.headers` are the headers of an
// OUTBOUND request this code is about to send.
axios.interceptors.request.use((config) => {
  const a = 1;
  exec(`echo ${config.headers.x}`);
  return config;
});
