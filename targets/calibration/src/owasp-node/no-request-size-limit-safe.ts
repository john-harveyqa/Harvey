import express from "express";
import helmet from "helmet";

// TRUE NEGATIVE (N-BODY-LIMIT-TWIN, GitLab #1090): the benign twin of
// src/owasp-node/no-request-size-limit.ts for harvey-body-parser-no-limit. The same body parsers,
// each given an explicit `limit`, and the raw handler reads the parsed body instead of buffering
// an unbounded stream. The rule's pattern-not carves out exactly a parser options object carrying
// `limit`. helmet so the Express header detectors have nothing to say either.
const app = express();
app.use(helmet());

app.use(express.json({ limit: "100kb" }));
app.use(express.urlencoded({ extended: false, limit: "100kb" }));

app.post("/ingest", (req, res) => {
  res.json({ bytes: Buffer.byteLength(JSON.stringify(req.body)) });
});

export default app;
