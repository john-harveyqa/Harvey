import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { readRecursiveSafe } from "../../src/fs-walk";
import { freeScanCredentialTesting } from "../../src/scan/trufflehog-verification-policy";
import { PAID_FOOTNOTE, PII_FOOTNOTE, PII_HEADLINE } from "./components/ClaimMarks";

// GitLab #2896: the operator's rulings on what the public site may claim, held on the pages as a
// visitor and a search engine receive them. Every page is rendered, so a claim moved into a shared
// component or a structured-data block is still read.

// The sample report's findings are the audited sample app's own text (its code, its rule messages), generated
// by `sample-report.ts generate`; they are not the site's copy, so the pages are rendered without them. The
// cover, the description and every other word of the page are still read.
vi.mock("./sample-report/sample-data", async (importOriginal) => {
  const real = await importOriginal<typeof import("./sample-report/sample-data")>();
  return { ...real, sampleModules: real.sampleModules.map((module) => ({ ...module, findings: [], notes: [] })) };
});

const APP = fileURLToPath(new URL(".", import.meta.url));
const LLMS = readFileSync(new URL("../public/llms.txt", import.meta.url), "utf8");
const PAGE_FILES = readRecursiveSafe(APP).filter((path) => /(^|\/)page\.tsx$/.test(path)).sort();

interface RenderedPage {
  route: string;
  html: string;
  /** Visible text, one entry per text node, entities decoded and whitespace collapsed. */
  visible: string[];
  /** Every string inside the page's JSON-LD blocks. */
  jsonLd: string[];
  /** Every string in the page's exported metadata. */
  metadata: string[];
}

const decode = (text: string): string =>
  text.replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
const collapse = (text: string): string => text.replace(/\s+/g, " ").trim();
const escaped = (text: string): string => renderToStaticMarkup(React.createElement("span", null, text)).slice(6, -7);

function strings(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (Array.isArray(value)) return value.flatMap(strings);
  if (value && typeof value === "object") return Object.values(value).flatMap(strings);
  return [];
}

const JSON_LD = /<script type="application\/ld\+json">([\s\S]*?)<\/script>/g;

const pages: RenderedPage[] = [];

beforeAll(async () => {
  // Vitest's TSX transform uses the classic runtime; Next supplies its own JSX runtime.
  vi.stubGlobal("React", React);
  for (const file of PAGE_FILES) {
    const mod = (await import(`${APP}${file}`)) as { default: () => React.ReactNode; metadata?: unknown };
    const html = renderToStaticMarkup(React.createElement(mod.default));
    const body = html.replace(/<script[\s\S]*?<\/script>/g, " ");
    pages.push({
      route: file === "page.tsx" ? "/" : `/${file.replace(/\/page\.tsx$/, "")}`,
      html,
      visible: body.split(/<[^>]+>/).map((node) => collapse(decode(node))).filter(Boolean),
      jsonLd: [...html.matchAll(JSON_LD)].flatMap((m) => strings(JSON.parse(m[1]))),
      metadata: strings(mod.metadata),
    });
  }
});

afterAll(() => vi.unstubAllGlobals());

const page = (route: string): RenderedPage => {
  const hit = pages.find((p) => p.route === route);
  if (!hit) throw new Error(`no rendered page for ${route}`);
  return hit;
};

const PAID_MARK = '<sup class="claim-mark" data-claim="paid">*</sup>';
const PII_MARK = '<sup class="claim-mark" data-claim="pii">†</sup>';
const paidNote = `<p data-footnote="paid">${escaped(PAID_FOOTNOTE)}</p>`;
const piiNote = `<p data-footnote="pii">${escaped(PII_FOOTNOTE)}</p>`;

describe("paid-only claims carry an asterisk and the page carries the footnote (ruling 4)", () => {
  it("renders every page in the route tree", () => {
    expect(pages.map((p) => p.route)).toContain("/");
    expect(pages.length).toBe(PAGE_FILES.length);
  });

  it("puts the footnote on every page with a marked claim, and on no other page", () => {
    const mismatched = pages
      .filter((p) => p.html.includes(PAID_MARK) !== p.html.includes(paidNote))
      .map((p) => `${p.route}: marked ${p.html.includes(PAID_MARK)}, footnote ${p.html.includes(paidNote)}`);
    expect(mismatched).toEqual([]);
    // The pages the rulings name as carrying paid-only claims; the convention must not pass on zero pages.
    expect(pages.filter((p) => p.html.includes(PAID_MARK)).map((p) => p.route)).toEqual(
      expect.arrayContaining(["/", "/sample-report", "/supabase-security-audit", "/the-audit"]),
    );
  });

  it("marks the paid-only clauses of the module list on /the-audit", () => {
    // The live pen-test and mutation run are the Full audit; Core Web Vitals is the Lighthouse run; grading a run of
    // your end-to-end suites needs the suite run. The rest of each module card runs on the free scan.
    const html = page("/the-audit").html;
    expect(html).toContain(`<h3>Live pen-test${PAID_MARK}</h3>`);
    for (const clause of ["how we prove it", "and Core Web Vitals", "We run mutation testing", "whether each passes, fails, flakes or asserts too little"]) {
      expect(html, clause).toContain(`${clause}${PAID_MARK}`);
    }
  });

  it("places the footnote after the last marked claim", () => {
    const misplaced = pages
      .filter((p) => p.html.includes(paidNote) && p.html.indexOf(paidNote) < p.html.lastIndexOf(PAID_MARK))
      .map((p) => p.route);
    expect(misplaced).toEqual([]);
  });

  it("writes no asterisk or dagger by hand, outside code and the shared markers", () => {
    const stray = pages.flatMap((p) => {
      const rest = p.html
        .replace(/<script[\s\S]*?<\/script>/g, " ")
        .replace(/<pre[\s\S]*?<\/pre>/g, " ")
        .replace(/<code[\s\S]*?<\/code>/g, " ")
        .split(PAID_MARK).join(" ")
        .split(PII_MARK).join(" ")
        .replace(paidNote, " ")
        .replace(piiNote, " ");
      const text = collapse(decode(rest.replace(/<[^>]+>/g, " ")));
      // A footnote-style asterisk follows a word, a full stop or a tick ("fix.*", "live*"); the asterisks
      // in sample code and query text ("VITE_*", "total * 100", "select *") do not.
      return [...text.matchAll(/[\p{L}\p{N}.)✓]\*(?=[\s,.;:]|$)|†/gu)].map((m) => `${p.route}: …${text.slice(Math.max(0, (m.index ?? 0) - 50), (m.index ?? 0) + 10)}`);
    });
    expect(stray).toEqual([]);
  });

  it("gives an asterisked FAQ answer the same text in the page and in its structured data", () => {
    const audit = page("/supabase-security-audit");
    const faqAnswers = [...audit.html.matchAll(/<div class="faq-item"><h3>[\s\S]*?<\/h3><p>([\s\S]*?)<\/p><\/div>/g)].map((m) =>
      collapse(decode(m[1].replace(/<[^>]+>/g, ""))),
    );
    const ldAnswers = [...audit.html.matchAll(JSON_LD)].flatMap((m) =>
      (JSON.parse(m[1]) as { mainEntity: { acceptedAnswer: { text: string } }[] }).mainEntity.map((q) => q.acceptedAnswer.text),
    );
    expect(ldAnswers).toEqual(faqAnswers);
    expect(ldAnswers).toContain("Every finding comes with a fix.* The audit includes a free re-verification of the critical findings after you ship the fixes.");
    // Structured data with an asterisk is only published beside the footnote that explains it.
    for (const p of pages) if (p.jsonLd.some((text) => text.includes("*"))) expect(p.html, p.route).toContain(paidNote);
  });

  it("ends llms.txt with the footnote exactly when it marks a claim, on a line Markdown does not read as a bullet", () => {
    const footnote = "Claims marked * are delivered by the paid report only.";
    expect(LLMS.replace(footnote, "").includes("*")).toBe(true);
    expect(LLMS.trimEnd().split("\n").at(-1)).toBe(footnote);
    // A line that starts with an asterisk is a Markdown list item, not a footnote.
    expect(LLMS.split("\n").filter((line) => /^\s*\*/.test(line))).toEqual([]);
  });
});

describe("the PII headline carries its details footnote (ruling 7)", () => {
  it("marks every use of the headline and footnotes it on that page", () => {
    const problems = pages.flatMap((p) => {
      const html = p.html.replace(piiNote, " ");
      const uses = html.split(PII_HEADLINE).length - 1;
      const marked = html.split(PII_HEADLINE + PII_MARK).length - 1;
      const out: string[] = [];
      if (uses !== marked) out.push(`${p.route}: ${uses - marked} unmarked use(s) of the headline`);
      if (html.includes(PII_MARK) !== p.html.includes(piiNote)) out.push(`${p.route}: dagger ${html.includes(PII_MARK)}, footnote ${p.html.includes(piiNote)}`);
      if ([...p.jsonLd, ...p.metadata].some((text) => text.includes(PII_HEADLINE))) out.push(`${p.route}: headline in structured data or metadata, with no footnote there`);
      return out;
    });
    expect(problems).toEqual([]);
    expect(pages.filter((p) => p.html.includes(PII_HEADLINE + PII_MARK)).map((p) => p.route)).toEqual(expect.arrayContaining(["/", "/pricing"]));
    expect(LLMS.includes(PII_HEADLINE)).toBe(LLMS.includes("†"));
  });

  it("says in the footnote what the live check covers and what it does not", () => {
    expect(PII_FOOTNOTE.startsWith(`† ${PII_HEADLINE}:`)).toBe(true);
    expect(PII_FOOTNOTE).toContain("who can read your personal-data columns");
    expect(PII_FOOTNOTE).toContain("grants and row policies");
    expect(PII_FOOTNOTE).toContain("Encryption and masking are not assessed.");
  });
});

describe("/data-handling names everyone who receives client-derived data (ruling 5)", () => {
  it("lists each recipient and what it receives", () => {
    const text = collapse(page("/data-handling").visible.join(" "));
    for (const phrase of [
      "Anthropic (Claude)",
      "Anthropic receives the source code under review",
      "The OSV vulnerability database and the npm registry",
      "the names and versions of your dependencies",
      "tests it against the vendor that issued it, so that vendor receives the key or token",
      "The server your code names",
      "Supabase's management API for your own project",
      "Your issue tracker",
      "Resend",
      "Vercel",
      "We will not add a recipient of your code or data without updating this page.",
      "Harvey does not use your code or data to train models",
      "Last updated: 2026-12-24",
    ]) expect(text, phrase).toContain(phrase);
    // The claim this replaced: only the email provider and the site host received anything.
    expect(text).not.toMatch(/today it is the email provider|sub-processor that receives your code/i);
  });
});

describe("/data-handling states which credentials each tier tests (operator ruling on GitLab #2909)", () => {
  const text = (): string => collapse(page("/data-handling").visible.join(" "));

  it("says the free scan tests API keys and tokens and opens no connection to a server your code names", () => {
    for (const phrase of [
      "By default no credential the scan finds is tested or sent anywhere, and each one is reported as \"found, not tested\"",
      "If you agree to credential testing, then when the free scan finds an API key or token, it tests it against the vendor that issued it",
      "It does not test a credential whose test would connect to a server your code names, or to an address written in the credential itself; it reports each one as \"found, not tested\"",
      "the free scan opens no connection to a server named in your code",
      "The free scan does not test these logins; it reports them as \"found, not tested\"",
      "Even with your agreement, the free scan does not test a database login, or any other credential whose test would connect to a server named in your code, and opens no connection to such a server.",
    ]) expect(text(), phrase).toContain(phrase);
  });

  it("says paid audits test those logins by connecting to the server your code names, which can be production", () => {
    for (const phrase of [
      "The server your code names — on paid audits only",
      "Harvey tests it by connecting to the server the code names with that credential, so that server receives the login. It can be your own production database or another party's server.",
      "On both paid tiers, if you agree to credential testing, every credential found in your code is tested, database and other logins included, which means connecting to the server the code names",
      "With your agreement, paid audits do test those credentials, by connecting to the server your code names, which can be your own production database.",
    ]) expect(text(), phrase).toContain(phrase);
    // The claims this replaced: every credential went to "the service that issued it", the Full audit "never
    // contacted" production, and the free scan read the code and nothing more.
    expect(text()).not.toMatch(/service that issued|never stood up, never attacked, and never contacted|that's all/);
  });

  it("keeps every no-production-contact claim to the free scan or the pen-test, on every page and in llms.txt", () => {
    // Paid audits test the credentials found in your code against the server the code names, which can be
    // production, so a "never touches / never contacts / no contact" claim about production holds only for the free
    // scan or the pen-test's stand-up. Read per sentence, within each heading, paragraph, list item or cell of a page,
    // and within each paragraph, heading or list item of llms.txt, so a heading's scope does not leak into the text
    // below it.
    const sentences = (blocks: string[]): string[] =>
      blocks.flatMap((block) => collapse(block).split(/(?<=[.!?])\s+(?=[A-Z"])/)).filter(Boolean);
    const pageBlocks = (html: string): string[] =>
      decode(html.replace(/<script[\s\S]*?<\/script>/g, " ").replace(/<\/(?:h[1-6]|p|li|td|th|div|ul|ol)>/g, "\n").replace(/<[^>]+>/g, " ")).split("\n");
    const llmsBlocks = LLMS.split(/\n\s*\n|\n(?=#|- |\d+\. )/);
    const claim = /\b(?:never\s+(?:touch|touches|touched|contact|contacts|contacted)|no\s+(?:production\s+)?contact)\b/i;
    const scoped = /free scan|source-only|pen-test|stand-up/i;
    const texts = [...pages.map((p) => ({ route: p.route, blocks: pageBlocks(p.html) })), { route: "llms.txt", blocks: llmsBlocks }];
    const offenders = texts.flatMap(({ route, blocks }) =>
      sentences(blocks).filter((sentence) => claim.test(sentence) && /production/i.test(sentence) && !scoped.test(sentence)).map((sentence) => `${route}: ${sentence}`),
    );
    // Each of these is scoped by its surroundings, read on 2026-12-14: the homepage step is the first of "Start free"
    // and names the free report's turnaround; the form note sits under "Run the free scan" and follows "Source-only.";
    // the /data-handling bullet's bold label is "Free scan — source only.".
    expect(offenders).toEqual([
      "/data-handling: No database, no API keys, no production contact.",
      "/: No database, no keys, no production contact.",
      "/: No database, no credentials, no production contact.",
    ]);
  });

  // freeScanCredentialTesting() is derived from the policy the free scan's TruffleHog arguments are built from
  // (--include-detectors for the vendor-verified pass, --no-verification for the rest), so this holds the page to
  // what the scan does. A change to the scanner's statement fails here until the page is re-read.
  it("names the credential kinds the free scan tests, as the scanner states them", () => {
    const testing = freeScanCredentialTesting();
    const list = /<ul data-free-scan-untested="true">([\s\S]*?)<\/ul>/.exec(page("/data-handling").html)?.[1] ?? "";
    const listed = [...list.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => decode(m[1]));
    expect(listed).toEqual(testing.reportedFoundNotTested.map((group) => group.label));
    for (const group of testing.reportedFoundNotTested) expect(group.detectors.length, group.kind).toBeGreaterThan(0);
    // "No connection to a server named in your code" holds only while the database logins are held back.
    expect(testing.reportedFoundNotTested.find((group) => group.kind === "database")?.detectors).toEqual(expect.arrayContaining(["Postgres", "MongoDB", "JDBC"]));
    // What the free scan does test, and what the paid tiers do, as the page words them.
    expect(testing.tested).toBe("API keys and tokens, tested against the service that issued them, once you agree to credential testing");
    expect(testing.testedDetectorCount).toBeGreaterThan(0);
    expect(text()).toContain("when the free scan finds an API key or token, it tests it against the vendor that issued it");
    expect(testing.paidEngagements).toBe("once you agree to credential testing, test every credential found, including these, which means connecting to the host the code names");
    expect(text()).toContain("On a paid audit where you agree to credential testing, those are tested too, by connecting to the server your code names with the credential found");
  });

  it("points the paid tiers' read-only sentences to the login test on /data-handling", () => {
    const pointer = "If you agree to credential testing, paid audits also test any database or other login found in your code by connecting to the server it names; the data-handling page (harvey-qa.com/data-handling) lists what each tier contacts.";
    expect(page("/supabase-security-audit").jsonLd).toContain(
      "Not for the free scan — it runs on source only, no credentials. Only the Connected and Full tiers read your production database, and only read-only. The Full-tier pen-test runs against a copy Harvey stands up on its own machines, never against your production. " + pointer,
    );
    const layout = readFileSync(new URL("./layout.tsx", import.meta.url), "utf8");
    expect(layout).toContain("if you decline, those checks are recorded as not run in the coverage ledger and the rest still runs. " + pointer);
    for (const route of ["/", "/pricing"]) {
      expect(collapse(page(route).visible.join(" ")), route).toContain("Read-only access — nothing stood up; logins found in your code are tested only if you agree ( what that contacts )");
      expect(page(route).html, route).toContain('href="/data-handling#who-receives-your-data"');
    }
    expect(page("/data-handling").html).toContain('id="who-receives-your-data"');
  });
});

describe("value sampling is described as built and opt-in (ruling 6)", () => {
  it("says it is off by default and runs only with written opt-in, and nowhere that it is unbuilt", () => {
    expect(collapse(page("/data-handling").visible.join(" "))).toContain("off by default; runs only with your written opt-in");
    const unbuilt = /exists as a design only|not built it|cannot run against your engagement/i;
    const offenders = [
      ...pages.filter((p) => unbuilt.test([...p.visible, ...p.jsonLd, ...p.metadata].join(" "))).map((p) => p.route),
      ...(unbuilt.test(LLMS) ? ["llms.txt"] : []),
    ];
    expect(offenders).toEqual([]);
  });
});

// Ruling 3: "readiness report" everywhere, and "verdict" only where the sentence is about a paid
// tier. Each sentence below was reviewed as being about a paid report or a paid tier; a new one
// fails here until it is reviewed and added.
const PAID_TIER_VERDICT_SENTENCES: Record<string, string[]> = {
  "/": [
    // The hero scorecard's verdict label, which carries the paid-report asterisk.
    "Verdict",
    // The Connected price card.
    "All ten modules, reviewed with real verdicts",
  ],
  "/pricing": [
    "All ten modules, reviewed with real verdicts",
    "Connected is the complete review of all ten modules with real verdicts, plus a read of your live database (RLS, Supabase advisors, drift between your deployed schema and your committed migrations, PII in production).",
  ],
  "/supabase-security-audit": [
    // The Connected audit's pricing line.
    "The full review with real verdicts, plus a read of your live database: live RLS, Supabase advisors, drift between your deployed schema and your committed migrations, PII in production.",
  ],
  "/sample-report": [
    // The sample cover's verdict label, which carries the paid-report asterisk, and the page's
    // description of the sample as the paid report's layout.
    "Verdict",
    "A sample Harvey audit report in the paid report's layout: its verdict, findings ranked by blast radius across all ten modules, each with evidence and a named fix, and the coverage ledger showing what ran and what didn't.",
    "The paid report's layout: its verdict, ranked findings with named fixes, and the coverage ledger.",
  ],
};
const LLMS_VERDICT_SENTENCES = [
  "- Connected audit (from $500, priced by codebase size): the full review with real verdicts plus a read of the live database (RLS, Supabase advisors, drift between your deployed schema and your committed migrations, PII).",
];

const verdictSentences = (texts: string[]): string[] =>
  texts.flatMap((text) => collapse(text).split(/(?<=[.!?])\s+/)).filter((sentence) => /verdict/i.test(sentence));

describe('"verdict" only where the text is about a paid tier (ruling 3)', () => {
  it("uses the word only in the reviewed paid-tier sentences, on every page", () => {
    const found = Object.fromEntries(
      pages
        .map((p) => [p.route, verdictSentences([...p.visible, ...p.jsonLd, ...p.metadata]).sort()] as const)
        .filter(([, sentences]) => sentences.length > 0),
    );
    const expected = Object.fromEntries(Object.entries(PAID_TIER_VERDICT_SENTENCES).map(([route, s]) => [route, [...s].sort()]));
    expect(found).toEqual(expected);
  });

  it("uses it in llms.txt and the site-wide metadata only where reviewed", () => {
    expect(verdictSentences(LLMS.split(/\n(?=- |\d+\. |\n|#)/))).toEqual(LLMS_VERDICT_SENTENCES);
    for (const file of ["layout.tsx", "opengraph-image.tsx"]) expect(readFileSync(`${APP}${file}`, "utf8"), file).not.toMatch(/verdict/i);
  });
});
