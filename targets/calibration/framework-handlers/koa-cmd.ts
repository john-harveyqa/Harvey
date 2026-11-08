import Router from "@koa/router";
import { exec } from "node:child_process";

const router = new Router();

// PLANTED BUG (P-CMD-KOA-CTX, GitLab #1640): Koa hands the request to the handler as `ctx`, and the
// body parser puts the payload on `ctx.request.body`. Neither name is one the shared request-source
// block recognises, so the object is bound by the route callback that receives it.
router.post("/convert", async (ctx) => {
  const file = ctx.request.body.file;
  exec(`convert ${file} out.png`);
  ctx.body = "ok";
});

export default router;
