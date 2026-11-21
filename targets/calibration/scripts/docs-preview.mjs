import fs from "node:fs";
import path from "node:path";
import express from "express";

// PLANTED BUG (P-PATH-MOUNTED-HANDLER, GitLab #1844): a docs preview router under scripts/. It never calls
// listen itself (the app that mounts it does), so the folder name alone used to lower the row to Low. It
// registers a route by code, so it takes requests: `..` in the slug reads any file the process can.
export const docsPreview = express.Router();

docsPreview.get("/docs/:slug", (req, res) => {
  res.json({ doc: fs.readFileSync(path.join("docs-src", req.params.slug), "utf8") });
});
