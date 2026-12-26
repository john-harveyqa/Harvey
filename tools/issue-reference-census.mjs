#!/usr/bin/env node
// Census of issue-number references in Harvey's non-test source and in what a client receives
// (GitLab #1407).
//
// WHY. Since the move from GitHub to GitLab, a bare `#N` in this repo is ambiguous: GitLab iids differ
// from the GitHub numbers written before the move, and some references were written after it, in
// either numbering. A client-facing string that names `#2206` points at an issue GitLab does not have.
//
//   node tools/issue-reference-census.mjs [--json <out>] [--write-index <path>] [--archive <dir>]
//
// It reports two populations:
//   1. SOURCE: every `#N` (2-5 digits) inside a comment or string literal of non-test src/**/*.ts and
//      report-template/*.mjs, and inside src/scan/rules/**/*.yml (rule text or YAML comment).
//   2. DELIVERED: every `#N` inside the committed calibration deliverable (dry-run/*.json), which is
//      text a client reads. Measured from the assembled artifacts, not inferred from source.
//
// Each reference is classified by its written FORM first:
//   gitlab    `GitLab #N`
//   github    `GitHub #N` (with or without "(archived)")
//   other     another repository's issue: `ATC #N`, `AoP #N`, `owner/repo#N`, an upstream `PR #N`
//   bare      none of the above
// and a bare reference by WHEN its line was written (`git blame` author time) against the first GitLab
// issue (2026-10-11T06:09:36Z): before it, the number is a GitHub number by construction; after it, the
// host is ambiguous and the census says so rather than guessing.
//
// --write-index refreshes src/issue-reference-index.json, the snapshot the GitLab #1407 guard test
// resolves delivered references against: every GitLab issue iid (`glab api`, paginated) and every
// GitHub issue number in the local issue archive's github-issue-map.csv.

import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";
import { URL } from "node:url";
import { parse as parseYaml } from "yaml";
import { isCliEntryPoint } from "../src/cli-entry-point.ts";
import { glabJsonReader, PACE_SECONDS } from "../src/rate-limit-retry.ts";

const require = createRequire(import.meta.url);
const ts = require("typescript");

const CUTOVER = Date.parse("2026-10-11T06:09:36Z");
// A `#` right after `&` is an HTML numeric character reference (`&#39;`), not an issue number.
const REF = /(?<!&)#(\d{2,5})\b/g;
const DEFAULT_ARCHIVE = join(homedir(), ".codex/issue-backups/gitlab.com/harvieux-enterprises-group/Harvey");
const DELIVERED = ["dry-run/findings.json", "dry-run/findings-report.json", "dry-run/scorecard.json", "dry-run/pii-data-map.json"];

const args = process.argv.slice(2);
const option = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; };
const archive = option("--archive") ?? DEFAULT_ARCHIVE;
const git = (...argv) => execFileSync("git", argv, { encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });

/** The written form of the reference whose `#` starts at `at` in `text`. */
export function referenceForm(text, at) {
  const before = text.slice(Math.max(0, at - 40), at);
  // Another repository first: "ATC GitLab #517" is ATC's issue, not Harvey's.
  if (/(?:\b(?:ATC|AoP|atc|aop|ci-infrastructure)(?:\s+(?:GitHub|GitLab|issue|MR|PR|finding))?\s*$)|[\w.-]+\/[\w.-]+$|\bPR\s*$|\bpull request\s*$/.test(before)) return "other";
  if (/GitLab\s*$/.test(before)) return "gitlab";
  if (/GitHub\s*$/.test(before)) return "github";
  return "bare";
}

// GitLab #1664: one resolver for every guard that reads issue references out of client-facing text, so
// each of them sees the same forms. Longest forms first so a URL's own `/issues/636` or a `GitLab #N`
// is one mention, not two.
const MENTION = /https?:\/\/[^\s)>\]"'`]+|(?<![\w!])!(\d+)\b|(?<!&)#(\d+)\b|\bissues?\s+(\d+)\b/gi;

function urlMention(raw) {
  let url;
  try { url = new URL(raw.replace(/[.,;:]+$/, "")); } catch { return { kind: "other" }; }
  const path = url.pathname;
  if (url.hostname === "gitlab.com") {
    const issue = /^\/harvieux-enterprises-group\/Harvey\/-\/(?:issues|work_items)\/(\d+)(?:\/|$)/i.exec(path);
    if (issue) return { kind: "gitlab", number: Number(issue[1]) };
    return /^\/harvieux-enterprises-group\/Harvey\/-\/merge_requests\/\d+/i.test(path) ? { kind: "merge-request" } : { kind: "other" };
  }
  if (url.hostname === "github.com") {
    const issue = /^\/[^/]+\/Harvey\/issues\/(\d+)(?:\/|$)/i.exec(path);
    if (issue) return { kind: "github", number: Number(issue[1]) };
    return /^\/[^/]+\/Harvey\/pull\/\d+/i.test(path) ? { kind: "merge-request" } : { kind: "other" };
  }
  return { kind: "other" };
}

/**
 * Every place `text` names an issue or merge request, whatever its spelling: `#N` of any length,
 * `GitLab #N`, `GitHub #N`, an issue or work_items URL, `issue N`, and `!N`. `kind` is
 * `gitlab | github | other | bare | merge-request`; `number` is absent when the form names no number
 * (another repository's URL). `issue N` with no host word names Harvey's tracker, so it is `gitlab`.
 */
export function issueMentions(text) {
  const out = [];
  for (const match of text.matchAll(MENTION)) {
    const raw = match[0];
    const at = match.index;
    if (raw.startsWith("http")) out.push({ ...urlMention(raw), raw, at });
    else if (match[1] !== undefined) out.push({ kind: "merge-request", number: Number(match[1]), raw, at });
    else if (match[2] !== undefined) out.push({ kind: referenceForm(text, at), number: Number(match[2]), raw, at });
    else {
      const form = referenceForm(text, at);
      out.push({ kind: form === "bare" ? "gitlab" : form, number: Number(match[3]), raw, at });
    }
  }
  return out;
}

/**
 * What a client could not open from `text`: a bare number, a merge request, a number GitLab never
 * issued, or a GitHub number outside the archive. `GitHub #N` must also say `(archived)`, because the
 * form is only for an issue with no GitLab counterpart (CLAUDE.md, "Hosting"). Another repository's
 * reference is out of scope. `index` is src/issue-reference-index.json.
 */
export function unresolvableReferences(text, index) {
  const out = [];
  for (const mention of issueMentions(text)) {
    const context = text.slice(Math.max(0, mention.at - 40), mention.at + mention.raw.length);
    if (mention.kind === "other") continue;
    if (mention.kind === "merge-request") out.push(`merge request reference ${mention.raw} is not an issue: …${context}`);
    else if (mention.kind === "bare") out.push(`bare (no host): …${context}`);
    else if (mention.kind === "gitlab" && !index.gitlabIssueIidRanges.some(([low, high]) => mention.number >= low && mention.number <= high)) out.push(`GitLab #${mention.number} does not exist: …${context}`);
    else if (mention.kind === "github" && mention.raw.startsWith("http")) out.push(`a GitHub URL does not open (the account is suspended); write GitHub #${mention.number} (archived): …${context}`);
    else if (mention.kind === "github" && !(String(mention.number) in index.githubToGitlab)) out.push(`GitHub #${mention.number} is not an archived issue: …${context}`);
    else if (mention.kind === "github" && !/^\s*\(archived\)/i.test(text.slice(mention.at + mention.raw.length))) out.push(`GitHub #${mention.number} must say "(archived)": …${context}`);
  }
  return out;
}

function sourceFiles() {
  return git("ls-files", "-z", "--", "src", "report-template").split("\0").filter((path) =>
    (/\.(ts|mjs)$/.test(path) && !/\.test\.ts$/.test(path) && !path.includes("__fixtures__")) || /^src\/scan\/rules\/.*\.ya?ml$/.test(path));
}

function blameTimes(path) {
  const times = [];
  let current = 0;
  for (const line of git("blame", "--line-porcelain", "--", path).split("\n")) {
    if (line.startsWith("author-time ")) current = Number(line.slice(12)) * 1000;
    else if (line.startsWith("\t")) times.push(current);
  }
  return times;
}

function lineOf(text, offset) {
  let line = 1;
  for (let at = text.indexOf("\n"); at !== -1 && at < offset; at = text.indexOf("\n", at + 1)) line++;
  return line;
}

export function tokenReferences(path, text) {
  const out = [];
  const push = (kind, body, start) => {
    for (const match of body.matchAll(REF)) {
      const offset = start + match.index;
      out.push({ path, line: lineOf(text, offset), kind, number: Number(match[1]), form: referenceForm(text, offset), context: text.slice(Math.max(0, offset - 60), offset + 12).replace(/\s+/g, " ") });
    }
  };
  if (/\.ya?ml$/.test(path)) {
    // YAML comments are maintainer text; everything else in a rule file is rule text, and a rule's
    // `message` becomes finding evidence in every engagement.
    let offset = 0;
    for (const line of text.split("\n")) {
      push(/^\s*#/.test(line) ? "comment" : "rule-text", line, offset);
      offset += line.length + 1;
    }
    return out;
  }
  // A standalone scanner has no template-literal context: after a `${...}` it re-reads the rest of the
  // template as code, so comments inside and after a template were classed as strings (GitLab #1495).
  // The parser knows which tokens are strings. Comments are trivia: the leading trivia of a token, and
  // a same-line trailing comment, which TypeScript does not report as leading trivia of the next token.
  // Every token is walked (getChildren), not only AST nodes, so a comment before `}` or inside `f(/* */)`
  // is reached too.
  const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const seen = new Set();
  const comments = (ranges) => {
    for (const range of ranges ?? []) {
      if (!seen.has(range.pos)) { seen.add(range.pos); push("comment", text.slice(range.pos, range.end), range.pos); }
    }
  };
  const visit = (node) => {
    if (ts.isJSDoc(node)) return;
    comments(ts.getLeadingCommentRanges(text, node.getFullStart()));
    comments(ts.getTrailingCommentRanges(text, node.getEnd()));
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) {
      push("string", text.slice(node.getStart(file), node.getEnd()), node.getStart(file));
    }
    for (const child of node.getChildren(file)) visit(child);
  };
  visit(file);
  return out;
}

function classifyBare(reference, times) {
  if (reference.form !== "bare") return reference.form;
  const written = times[reference.line - 1];
  return written === undefined ? "bare-unattributed" : written < CUTOVER ? "github-era" : "bare-after-migration";
}

function deliveredReferences() {
  const out = [];
  const visit = (value, path, pointer) => {
    if (typeof value === "string") {
      for (const match of value.matchAll(REF)) out.push({ path, pointer, number: Number(match[1]), form: referenceForm(value, match.index), context: value.slice(Math.max(0, match.index - 60), match.index + 12).replace(/\s+/g, " ") });
    } else if (Array.isArray(value)) value.forEach((item, i) => visit(item, path, `${pointer}/${i}`));
    else if (value && typeof value === "object") for (const [key, item] of Object.entries(value)) visit(item, path, `${pointer}/${key}`);
  };
  for (const path of DELIVERED) visit(JSON.parse(readFileSync(path, "utf8")), path, "");
  return out;
}

function ruleMessages() {
  const out = [];
  for (const path of sourceFiles().filter((p) => /\.ya?ml$/.test(p))) {
    const doc = parseYaml(readFileSync(path, "utf8"));
    for (const rule of doc?.rules ?? []) {
      const message = String(rule.message ?? "");
      for (const match of message.matchAll(REF)) out.push({ path, rule: rule.id, number: Number(match[1]), form: referenceForm(message, match.index) });
    }
  }
  return out;
}

function writeIndex(target) {
  const iids = [];
  const open = [];
  // Waits out HTTP 429 (GitLab #3582); a read that never clears throws, so no partial index is written.
  const api = glabJsonReader("issue-reference-census", { paceSeconds: PACE_SECONDS });
  for (let page = 1; ; page++) {
    const issues = api(`projects/:id/issues?state=all&per_page=100&order_by=created_at&sort=asc&page=${page}`);
    if (!Array.isArray(issues) || issues.length === 0) break;
    for (const issue of issues) {
      iids.push(issue.iid);
      if (issue.state === "opened") open.push(issue.iid);
    }
  }
  // GitLab #1312: a client-facing owner must name an issue someone still holds; the guard reads this set.
  const openGitlabIssueIids = [...new Set(open)].sort((a, b) => a - b);
  const sorted = [...new Set(iids)].sort((a, b) => a - b);
  // Stored as inclusive ranges: the project's iids are contiguous today, and a gap stays visible.
  const ranges = [];
  for (const iid of sorted) {
    const last = ranges[ranges.length - 1];
    if (last && iid === last[1] + 1) last[1] = iid; else ranges.push([iid, iid]);
  }
  const csv = readFileSync(join(archive, "exports/github-issue-map.csv"), "utf8").trim().split("\n");
  const header = csv[0].split(",");
  const github = header.indexOf("github_number"), gitlab = header.indexOf("gitlab_iid");
  if (github < 0 || gitlab < 0) throw new Error("github-issue-map.csv lacks github_number/gitlab_iid columns");
  const githubToGitlab = Object.fromEntries(csv.slice(1).map((row) => row.split(",")).map((cells) => [cells[github], Number(cells[gitlab])]));
  const index = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    source: { gitlab: "glab api projects/:id/issues?state=all (paginated)", github: "github-issue-map.csv in the local issue archive" },
    gitlabIssueIidRanges: ranges,
    openGitlabIssueIids,
    githubToGitlab,
  };
  // One row per line keeps a refresh reviewable as a diff without a 3,000-line file.
  const body = [
    "{",
    `  "schemaVersion": 1,`,
    `  "generatedAt": ${JSON.stringify(index.generatedAt)},`,
    `  "source": ${JSON.stringify(index.source)},`,
    `  "gitlabIssueIidRanges": ${JSON.stringify(ranges)},`,
    `  "openGitlabIssueIids": ${JSON.stringify(openGitlabIssueIids)},`,
    `  "githubToGitlab": {`,
    Object.entries(githubToGitlab).map(([github, iid]) => `    ${JSON.stringify(github)}: ${iid}`).join(",\n"),
    "  }",
    "}",
  ].join("\n");
  JSON.parse(body);
  writeFileSync(target, `${body}\n`);
  console.log(`wrote ${target}: ${sorted.length} GitLab iids in ${ranges.length} range(s) (${openGitlabIssueIids.length} open), ${Object.keys(githubToGitlab).length} mapped GitHub numbers`);
}

function main() {
  const indexTarget = option("--write-index");
  if (indexTarget) { writeIndex(indexTarget); return; }
  const source = [];
  for (const path of sourceFiles()) {
    const refs = tokenReferences(path, readFileSync(path, "utf8"));
    if (!refs.length) continue;
    const times = refs.some((r) => r.form === "bare") ? blameTimes(path) : [];
    for (const ref of refs) source.push({ ...ref, classification: classifyBare(ref, times) });
  }
  const delivered = deliveredReferences();
  const messages = ruleMessages();
  const tally = (rows, key) => rows.reduce((acc, row) => ({ ...acc, [row[key]]: (acc[row[key]] ?? 0) + 1 }), {});
  const byKind = {};
  for (const row of source) (byKind[row.kind] ??= []).push(row);
  console.log(`SOURCE: ${source.length} references in ${new Set(source.map((r) => r.path)).size} files`);
  for (const [kind, rows] of Object.entries(byKind)) console.log(`  ${kind}: ${rows.length} ${JSON.stringify(tally(rows, "classification"))}`);
  console.log(`RULE MESSAGES (become finding evidence): ${messages.length} ${JSON.stringify(tally(messages, "form"))}`);
  console.log(`DELIVERED (${DELIVERED.join(", ")}): ${delivered.length} ${JSON.stringify(tally(delivered, "form"))}`);
  const out = option("--json");
  if (out) writeFileSync(out, `${JSON.stringify({ cutover: new Date(CUTOVER).toISOString(), source, ruleMessages: messages, delivered }, null, 1)}\n`);
}

if (isCliEntryPoint(import.meta.url)) main();
