// GitLab #1676 — the committed Semgrep corpus TRACKS the shipped custom rules. It had drifted: five
// rules added after the 2026-10 capture were absent from its executed-rule list, and two rule
// messages carried the pre-rewrite issue numbers. The registry packs need the network, so the live
// rebuild comparison stays `pnpm semgrep-fixture-drift`; this is its offline half. Everything a
// custom rule contributes to the corpus is read straight from the YAML here, so a rule edit that
// changes a captured message, severity or metadata, or adds or removes a rule id the corpus's
// languages reach, fails the light suite until the corpus is re-captured
// (`node src/scan/__fixtures__/semgrep/build-corpus.mjs`, see its PROVENANCE.md).
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";
import { readNamesSafe } from "../fs-walk.js";

const RULES_DIR = new URL("./rules/semgrep/", import.meta.url);
const CORPUS_PATH = new URL("./__fixtures__/semgrep/semgrep-1.173.0-corpus.json", import.meta.url);
const NAMESPACE = "src.scan.rules.semgrep.";
// The corpus is built from .js/.jsx/.ts/.tsx files (plus a yaml workflow and an .npmrc that no custom
// rule targets), so only a rule that declares one of these languages can appear in its executed list.
const CORPUS_LANGUAGES = new Set(["javascript", "js", "typescript", "ts"]);

interface YamlRule {
  id: string;
  languages: string[];
  message: string;
  severity: string;
  metadata?: Record<string, unknown>;
}

interface Corpus {
  results: { check_id: string; extra: { message: string; severity: string; metadata: Record<string, unknown> } }[];
  time: { rules: string[] };
}

function loadShippedRules(dir: URL = RULES_DIR): YamlRule[] {
  return readNamesSafe(fileURLToPath(dir))
    .filter((f) => f.endsWith(".yml"))
    .flatMap((f) => (parse(readFileSync(new URL(f, dir), "utf8")) as { rules: YamlRule[] }).rules);
}

function corpusDrift(rules: YamlRule[], corpus: Corpus): string[] {
  const problems: string[] = [];
  const byId = new Map(rules.map((r) => [NAMESPACE + r.id, r]));
  const executed = new Set(corpus.time.rules.filter((id) => id.startsWith(NAMESPACE)));
  for (const id of executed) if (!byId.has(id)) problems.push(`corpus executed ${id}, which no shipped rule file defines`);
  for (const [id, rule] of byId) {
    if (!rule.languages.some((l) => CORPUS_LANGUAGES.has(l))) continue;
    if (!executed.has(id)) problems.push(`shipped rule ${id} is missing from the corpus's executed-rule list`);
  }
  for (const result of corpus.results) {
    const rule = byId.get(result.check_id);
    if (!rule) continue;
    if (result.extra.message !== rule.message) problems.push(`${result.check_id}: captured message differs from the rule file`);
    if (result.extra.severity !== rule.severity) problems.push(`${result.check_id}: captured severity differs from the rule file`);
    if (!isDeepStrictEqual(result.extra.metadata, { ...rule.metadata })) {
      problems.push(`${result.check_id}: captured metadata differs from the rule file`);
    }
  }
  return problems;
}

describe("the committed Semgrep corpus tracks the shipped custom rules (#1676)", () => {
  const rules = loadShippedRules();
  const corpus = JSON.parse(readFileSync(CORPUS_PATH, "utf8")) as Corpus;

  it("has no drift between the corpus and the rule files", () => {
    expect(corpusDrift(rules, corpus)).toEqual([]);
  });

  it("fails when a rule message, a rule id or the executed list moves (the guard has a failing direction)", () => {
    const edited = rules.map((r) => (r.id === "harvey-open-redirect" ? { ...r, message: `${r.message} edited` } : r));
    expect(corpusDrift(edited, corpus)).toEqual(["src.scan.rules.semgrep.harvey-open-redirect: captured message differs from the rule file"]);

    const added = [...rules, { id: "harvey-new-rule", languages: ["typescript"], message: "m", severity: "WARNING" }];
    expect(corpusDrift(added, corpus)).toEqual(["shipped rule src.scan.rules.semgrep.harvey-new-rule is missing from the corpus's executed-rule list"]);

    const removed = rules.filter((r) => r.id !== "harvey-open-redirect");
    expect(corpusDrift(removed, corpus)).toContain("corpus executed src.scan.rules.semgrep.harvey-open-redirect, which no shipped rule file defines");

    const stale = { ...corpus, time: { rules: corpus.time.rules.filter((id) => !id.endsWith("harvey-unvalidated-resource-origin")) } };
    expect(corpusDrift(rules, stale)).toEqual(["shipped rule src.scan.rules.semgrep.harvey-unvalidated-resource-origin is missing from the corpus's executed-rule list"]);
  });
});
