import ldap from "ldapjs";

// PLANTED BUG: the request's `uid` is concatenated into the LDAP search
// FILTER. `*)(uid=*` closes the intended clause and opens a wildcard one, so a single-account
// lookup becomes a directory dump; against an LDAP-backed login the same rewrite authenticates as
// anyone. Review tier: taint-gated, the AST proves the request value reaches the filter.
// The client is built inside the handler with a connect timeout, so loading the module opens no
// connection and an unreachable directory answers 500 instead of hanging.
export default function handler(req, res) {
  let client;
  try {
    client = ldap.createClient({ url: process.env.LDAP_URL || "ldap://127.0.0.1:1", connectTimeout: 500, timeout: 500 });
  } catch {
    return res.status(500).json({ error: "directory unavailable" });
  }
  client.on("error", () => {});
  const timer = setTimeout(() => {
    client.destroy();
    if (!res.headersSent) res.status(504).json({ error: "directory timeout" });
  }, 1000);
  client.search("ou=users,dc=example,dc=com", { filter: `(uid=${req.query.uid})`, scope: "sub" }, (err) => {
    clearTimeout(timer);
    client.destroy();
    if (res.headersSent) return;
    if (err) return res.status(500).json({ error: "search failed" });
    res.status(200).json({ ok: true });
  });
}
