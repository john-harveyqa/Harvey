import fs from "node:fs";
import path from "node:path";
import express from "express";

// PLANTED BUG (P-PATH-MOUNTED-NAMED-HANDLER, GitLab #2099): the docs preview router of docs-preview.mjs with a
// NAMED handler behind a middleware, on a receiver not named app, router or server. The file creates the
// router, so its path-literal method call registers a route whatever the handler is called: `..` in the slug
// reads any file the process can.
export const docsPreview = express.Router();

function requireViewer(req, res, next) {
  next();
}

function serveDoc(req, res) {
  res.json({ doc: fs.readFileSync(path.join("docs-src", req.params.slug), "utf8") });
}

docsPreview.get("/docs/:slug", requireViewer, serveDoc);
