import { Hono } from "hono";
import { exec } from "node:child_process";
declare const cms: { latest(): Promise<{ body: string }> };

const app = new Hono();

// BENIGN TWIN (N-CMD-CMS-TWIN, GitLab #1640): inside a route callback, but `.body` is read off a
// content-store row the handler fetched for itself, not off the callback's own request parameter.
// Widening the request source to the framework shapes above must not turn `article.body` back
// into one (GitLab #1518 narrowed exactly this false positive away).
app.get("/render", async (c) => {
  const article = await cms.latest();
  exec(`render-article ${article.body}`);
  return c.text("ok");
});

export default app;
