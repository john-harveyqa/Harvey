#!/usr/bin/env node
// Browser DOMParser external-entity probe (GitLab #1023; GitHub-era #1708).
//
// harvey-xxe-parse rules client URL params OUT of class on one premise: browser-native
// DOMParser.parseFromString does not fetch or expand an external DTD or entity. That is a claim
// about current engines, so it has to stay re-measurable rather than remembered.
//
//   node tools/xxe-domparser-probe.mjs serve [--port 47611] [--out <dir>]
//     Starts a loopback capture server and prints the probe URL. Open it in each browser under
//     test (add `&engine=<label>` so the row is attributable). The page (1) fetches /liveness as
//     a direct-fetch control, (2) parses an XML payload whose external DOCTYPE, external general
//     entity and external parameter entity all point back at this server, with both XML MIME
//     types, and (3) POSTs the parser's observable result to /report. Every request is appended
//     to <out>/capture.jsonl. Entity-resolving control that proves the payload is live:
//     `xmllint --noent --loaddtd http://127.0.0.1:<port>/payload.xml?engine=xmllint`.
//
//   node tools/xxe-domparser-probe.mjs summarize [--out <dir>]
//     Exit 0: every browser report has liveness ok and the INTERNAL entity expanded (so the DTD
//             subset was really processed), and no DTD/entity URL was fetched by a browser UA.
//     Exit 1: a browser fetched a DTD/entity URL or expanded the external entity — the premise is
//             FALSIFIED and the out-of-class ruling needs revisiting.
//     Exit 127: no browser report captured, so the premise was not checked.
import { createServer } from "node:http";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { URL } from "node:url";

const args = process.argv.slice(2);
const command = args[0];
const option = (name, fallback) => {
  const index = args.indexOf(name);
  return index === -1 ? fallback : args[index + 1];
};
const outDir = option("--out", join(process.cwd(), "xxe-domparser-probe"));
const port = Number(option("--port", "47611"));
const captureLog = join(outDir, "capture.jsonl");

const DTD_PATHS = new Set(["/external.dtd", "/ext.dtd", "/entity.txt"]);

function payload(base, engineTag) {
  return [
    `<?xml version="1.0"?>`,
    `<!DOCTYPE probe SYSTEM "${base}/external.dtd?engine=${engineTag}" [`,
    `  <!ENTITY internal "INTERNAL-ENTITY-EXPANDED">`,
    `  <!ENTITY external SYSTEM "${base}/entity.txt?engine=${engineTag}">`,
    `  <!ENTITY % param SYSTEM "${base}/ext.dtd?engine=${engineTag}">`,
    `  %param;`,
    `]>`,
    `<probe><i>&internal;</i><e>&external;</e></probe>`,
  ].join("\n");
}

const PAGE = `<!doctype html>
<html><head><meta charset="utf-8"><title>DOMParser external-entity probe</title></head>
<body><pre id="out">running…</pre>
<script>
(async () => {
  const engine = __ENGINE__;
  const payload = __PAYLOAD__;
  const out = document.getElementById("out");
  const result = { engine, userAgent: navigator.userAgent, payloadSha256: "__DIGEST__", steps: {} };
  try {
    const r = await fetch("/liveness?engine=" + encodeURIComponent(engine));
    result.steps.liveness = { ok: r.ok, status: r.status, body: await r.text() };
  } catch (e) {
    result.steps.liveness = { ok: false, error: String(e) };
  }
  for (const mime of ["application/xml", "text/xml"]) {
    try {
      const doc = new DOMParser().parseFromString(payload, mime);
      const parserError = doc.getElementsByTagName("parsererror");
      const i = doc.querySelector("i");
      const e = doc.querySelector("e");
      result.steps[mime] = {
        parserErrorCount: parserError.length,
        parserErrorText: parserError.length ? (parserError[0].textContent || "").slice(0, 300) : null,
        internalEntityText: i ? i.textContent : null,
        externalEntityText: e ? e.textContent : null,
        serialized: new XMLSerializer().serializeToString(doc).slice(0, 600),
      };
    } catch (err) {
      result.steps[mime] = { threw: String(err) };
    }
  }
  await new Promise((r) => setTimeout(r, 1500));
  out.textContent = JSON.stringify(result, null, 2);
  try {
    await fetch("/report?engine=" + encodeURIComponent(engine), {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(result),
    });
    out.textContent += "\\n\\nREPORTED";
  } catch (e) {
    out.textContent += "\\n\\nREPORT FAILED: " + e;
  }
})();
</script></body></html>
`;

function log(entry) {
  appendFileSync(captureLog, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + "\n");
}

function serve() {
  mkdirSync(outDir, { recursive: true });
  const base = `http://127.0.0.1:${port}`;
  const template = payload(base, "ENGINE");
  const digest = createHash("sha256").update(template).digest("hex");
  writeFileSync(join(outDir, "payload.template.xml"), template);

  createServer((req, res) => {
    const url = new URL(req.url ?? "/", base);
    const ua = req.headers["user-agent"] ?? "";
    const engine = url.searchParams.get("engine") ?? "";
    log({ kind: "request", method: req.method, path: url.pathname, engine, ua });

    if (url.pathname === "/probe.html") {
      const tag = engine || "unlabelled";
      const body = PAGE
        .replace("__PAYLOAD__", JSON.stringify(payload(base, tag)))
        .replace("__ENGINE__", JSON.stringify(tag))
        .replace("__DIGEST__", digest);
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(body);
      return;
    }
    if (url.pathname === "/liveness") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("alive");
      return;
    }
    if (DTD_PATHS.has(url.pathname)) {
      log({ kind: url.pathname === "/entity.txt" ? "ENTITY-FETCH" : "DTD-FETCH", path: url.pathname, engine, ua });
      res.writeHead(200, { "content-type": url.pathname === "/entity.txt" ? "text/plain" : "application/xml-dtd" });
      res.end(url.pathname === "/entity.txt" ? "EXTERNAL-ENTITY-RESOLVED" : `<!ENTITY fetched "DTD-WAS-FETCHED">`);
      return;
    }
    if (url.pathname === "/payload.xml") {
      res.writeHead(200, { "content-type": "application/xml" });
      res.end(payload(base, engine || "raw"));
      return;
    }
    if (url.pathname === "/report" && req.method === "POST") {
      let data = "";
      req.on("data", (chunk) => { data += chunk; });
      req.on("end", () => {
        let report;
        try { report = JSON.parse(data); } catch { report = { raw: data }; }
        log({ kind: "REPORT", engine, ua, report });
        res.writeHead(204);
        res.end();
      });
      return;
    }
    res.writeHead(404);
    res.end();
  }).listen(port, "127.0.0.1", () => {
    log({ kind: "server-start", port, payloadSha256: digest });
    console.log(`probe: ${base}/probe.html?engine=<label>   payload sha256=${digest}   capture=${captureLog}`);
  });
}

function summarize() {
  if (!existsSync(captureLog)) {
    console.error(`no capture log at ${captureLog} — premise not checked`);
    process.exit(127);
  }
  const rows = readFileSync(captureLog, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line));
  const isBrowser = (ua) => /Mozilla\//.test(ua ?? "");
  const browserFetches = rows.filter((r) => (r.kind === "DTD-FETCH" || r.kind === "ENTITY-FETCH") && isBrowser(r.ua));
  const controlFetches = rows.filter((r) => (r.kind === "DTD-FETCH" || r.kind === "ENTITY-FETCH") && !isBrowser(r.ua));
  const reports = rows.filter((r) => r.kind === "REPORT");

  console.log(`${rows.length} capture rows; ${reports.length} browser report(s); ${browserFetches.length} browser DTD/entity fetch(es); ${controlFetches.length} non-browser control fetch(es)`);
  for (const r of controlFetches) console.log(`  control ${r.kind} ${r.path} engine=${r.engine} ua=${JSON.stringify(r.ua)}`);
  let falsified = browserFetches.length > 0;
  let incomplete = reports.length === 0;
  for (const r of browserFetches) console.log(`  FALSIFIER HIT: ${r.kind} ${r.path} engine=${r.engine} ua=${r.ua}`);
  for (const { report } of reports) {
    const steps = report.steps ?? {};
    const liveness = steps.liveness?.ok === true;
    const mimes = ["application/xml", "text/xml"].map((mime) => steps[mime] ?? {});
    const internal = mimes.every((s) => s.internalEntityText === "INTERNAL-ENTITY-EXPANDED");
    const external = mimes.some((s) => (s.externalEntityText ?? "") !== "");
    console.log(`  ${report.engine}: ua=${report.userAgent}`);
    console.log(`    liveness=${liveness} internalEntityExpanded=${internal} externalEntityText=${JSON.stringify(mimes.map((s) => s.externalEntityText))} parserErrors=${JSON.stringify(mimes.map((s) => s.parserErrorCount))}`);
    if (!liveness || !internal) incomplete = true;
    if (external) falsified = true;
  }
  if (falsified) {
    console.log("RESULT: premise FALSIFIED — a browser resolved an external DTD/entity");
    process.exit(1);
  }
  if (incomplete) {
    console.log("RESULT: not checked — no admissible browser report (needs liveness ok and the internal entity expanded)");
    process.exit(127);
  }
  console.log("RESULT: premise holds for every reported engine — no browser fetched or expanded an external DTD/entity");
}

if (command === "serve") serve();
else if (command === "summarize") summarize();
else {
  console.error("usage: node tools/xxe-domparser-probe.mjs <serve|summarize> [--port N] [--out <dir>]");
  process.exit(2);
}
