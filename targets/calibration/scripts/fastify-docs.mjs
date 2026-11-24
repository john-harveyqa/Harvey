import fs from "node:fs";
import path from "node:path";

// PLANTED BUG (P-PATH-FASTIFY-OPTIONS-ROUTE, GitLab #2099): a Fastify plugin under scripts/ that registers its
// route with a route-options object and a named handler. The app that registers the plugin listens; this file
// takes requests: `..` in the slug reads any file the process can.
const schema = { params: { type: "object", properties: { slug: { type: "string" } } } };

function serveDoc(req, reply) {
  reply.send(fs.readFileSync(path.join("docs-src", req.params.slug), "utf8"));
}

export default async function docsPlugin(fastify, opts) {
  fastify.get("/docs/:slug", { schema }, serveDoc);
}
