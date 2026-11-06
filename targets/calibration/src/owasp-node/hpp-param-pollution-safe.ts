import express from "express";
import helmet from "helmet";

// TRUE NEGATIVE (N-QUERY-TYPE-NARROWED-TWIN, GitLab #1090): the benign twin of
// src/owasp-node/hpp-param-pollution.ts for harvey-hpp-query-cast. The same
// `.includes` test on a query parameter, but the value is NARROWED with a runtime typeof check
// instead of being asserted `as string`, so a repeated parameter (an array) takes the rejection
// branch rather than silently changing the meaning of the comparison. The rule matches only the
// `as string` cast shapes. helmet so the Express header detectors have nothing to say either.
const app = express();
app.use(helmet());

app.get("/search", (req, res) => {
  const q = typeof req.query.q === "string" ? req.query.q : "";
  if (q.includes("..")) return res.status(400).json({ error: "bad query" });
  return res.json({ ok: true });
});

export default app;
