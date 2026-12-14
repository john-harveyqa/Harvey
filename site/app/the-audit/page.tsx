import type { Metadata } from "next";
import Link from "next/link";
import SiteHeader from "../components/SiteHeader";
import SiteFooter from "../components/SiteFooter";
import { ClaimFootnotes, Paid, PaidText, PiiMark } from "../components/ClaimMarks";
import { sampleModules } from "../sample-report/sample-data";
import { STACK_STATUS_LABELS, SUPPORTED_STACKS, type StackStatus } from "../../../src/supported-stacks";

const STACK_PILL: Record<StackStatus, string> = { full: "ran", partial: "part", "named-not-assessed": "named" };
const LEDGER_PILL = { ran: "ran", partial: "part", "requires-live-run": "notrun" } as const;

export const metadata: Metadata = {
  title: "The Audit — Harvey's ten-module methodology",
  description:
    "How a Harvey audit works: ten equally-weighted modules across security, tests, performance, data, and maintainability, a coverage ledger that shows what we didn't check, and a live pen-test that proves findings instead of flagging them.",
  alternates: { canonical: "/the-audit" },
  openGraph: {
    title: "The Audit — Harvey's ten-module methodology",
    description:
      "Ten equally-weighted modules, a coverage ledger, and a live pen-test that proves findings instead of flagging them.",
    url: "https://harvey-qa.com/the-audit",
    type: "article",
  },
};

// `paidHeading` and `paid` (clauses of `p`) carry the paid mark; `pii` puts the PII headline's dagger after `p`, and
// `after` is the text that follows it.
const MODULES: { n: string; h: string; paidHeading?: boolean; p: string; paid?: string[]; pii?: boolean; after?: string; tier: string }[] = [
  {
    n: "M1",
    h: "Multi-tenant security & access control",
    p: "Who can read and write what. We review auth boundaries, Row-Level Security policy semantics (not just on/off), service-role key exposure, IDOR, over-fetching API routes, and cross-tenant isolation — the class of flaw that lets one user reach another's data. We also check for missing security headers, including ones your hosting config (Netlify, Vercel) is meant to set.",
    tier: "Free (mechanical) → Connected and Full (live RLS, semantic review)",
  },
  {
    n: "M2",
    h: "Live pen-test",
    paidHeading: true,
    p: "On Supabase we stand up a copy of your stack locally, seed two tenants and two users, and actually try to cross the boundary — reading tenant B's rows as tenant A, probing auth attacks, session lifecycle, endpoints, storage objects, invitations and share links, data left behind after a delete, and service seams, plus the GraphQL API beside the REST one, Realtime channels when you opt in, a guest or third role, API tokens, race conditions, business-logic abuse and file uploads. On Prisma we stand up PostgreSQL with your migrations and try to cross between tenants through your app's own routes; auth and session attacks, injection confirmation and deleted-data checks are listed as not probed. Any other data layer has no stand-up yet, and the report says so. A finding here isn't a warning; it's the row we should never have been able to read. Every run also records what it stood up, and every access path it did not exercise, with the reason.",
    tier: "Full audit only (stands up your stack)",
  },
  {
    n: "M3",
    h: "Hotspot analysis",
    p: "Where complexity and change collide. We rank files by churn × complexity to find the few files that concentrate most of your bug risk — the ones that keep breaking every time you touch them — and add co-change coupling (files that always change together) and knowledge risk (code only one person has worked on).",
    tier: "Free (source)",
  },
  {
    n: "M4",
    h: "Duplication",
    p: "Copy-pasted logic that drifts out of sync, so a fix in one place silently misses the others. We measure duplicated blocks and near-miss clones that diverged after being copied.",
    tier: "Free (source)",
  },
  {
    n: "M5",
    h: "Dead code / slop",
    p: "What's shipped but never runs — unused exports, unreachable files, dependencies you no longer need. The dead weight an AI assistant tends to leave behind.",
    tier: "Free (source)",
  },
  {
    n: "M6",
    h: "Maintainability / simplification",
    p: "Hand-rolled code that has a safer, standard replacement. We flag reinvented auth, ad-hoc parsers, and fragile custom logic, then — on the paid tiers — name the specific library or pattern to replace it with.",
    tier: "Free (indicators) → Connected and Full (named replacement)",
  },
  {
    n: "M7",
    h: "Performance",
    p: "N+1 queries, missing indexes, render-time fetch waterfalls, RLS policies that re-evaluate per row, and Core Web Vitals. What will get slow — and what will fall over — when traffic scales.",
    paid: ["and Core Web Vitals"],
    tier: "Free (code) → Connected (DB advisors) → local Lighthouse",
  },
  {
    n: "M8",
    h: "Test quality",
    p: "Which of your tests can't actually catch a bug. We run mutation testing — deliberately break your code and report which tests still pass anyway. A green suite that can't fail is worse than no suite, because it's trusted. Journey Coverage grades the end-to-end suites you already have (Playwright, Cypress, WebdriverIO, Vitest Browser): which user journeys they reach, and whether each passes, fails, flakes or asserts too little.",
    paid: ["We run mutation testing", "and whether each passes, fails, flakes or asserts too little"],
    tier: "Free (test-intent) → Full (mutation run)",
  },
  {
    n: "M9",
    h: "Server→client boundaries",
    p: "Server→client data leaks, environment variables reachable from the browser, and server actions missing auth or input validation — the ways a boundary quietly becomes public. Every check runs on Next.js with Supabase. With another data layer, the three checks that read Supabase query shapes (a full database row passed to a Client Component, cache configuration, data-fetching waterfalls) are named in the ledger as not assessed; a row returned whole from a Server Action or a page's props loader is still checked. Remix, React Router 7 and TanStack Start get the core checks, and a framework we don't yet model is named in the ledger as not assessed, never run on a false premise.",
    tier: "Free (source)",
  },
  {
    n: "M10",
    h: "Data classification",
    p: "Every column holding PII, PHI, or PCI data, and whether it's protected. Mapped from your schema for free, and verified against your live database on the connected tier",
    pii: true,
    after: ".",
    tier: "Free (schema) → Connected (live)",
  },
];

export default function TheAudit() {
  return (
    <>
      <SiteHeader />
      <main>
        <div className="hero page-hero">
          <div className="wrap">
            <span className="crumb">
              <Link href="/">Harvey</Link> / The audit
            </span>
            <span className="eyebrow" style={{ marginTop: "14px" }}>
              Methodology
            </span>
            <h1>What a Harvey audit actually does.</h1>
            <p className="lede">
              Ten modules, equal weight — a senior quality leader&apos;s read across your whole codebase, not a
              single-issue scan. Here is exactly what runs, how we prove it
              <Paid />, and how we tell you what we didn&apos;t
              check.
            </p>
            <div className="hero-cta">
              <Link href="/#scan" className="btn btn-primary">
                Run the free scan →
              </Link>
              <a href="/pricing" className="btn btn-ghost">
                See pricing
              </a>
            </div>
          </div>
        </div>

        <section>
          <div className="wrap sec-head">
            <span className="eyebrow">Ten modules · equal weight</span>
            <h2>The ten modules.</h2>
            <p>
              No module is the headline. The deliverable is the true state of your codebase across all ten — one
              readiness report. Each module runs at the tier its data allows; nothing runs at a shallower depth than
              your engagement supports.
            </p>
          </div>
          <div className="wrap">
            <div className="prose" style={{ maxWidth: "none" }}>
              {MODULES.map((m) => (
                <div className="method-mod" key={m.n}>
                  <span className="n">{m.n}</span>
                  <h3>
                    {m.h}
                    {m.paidHeading && <Paid />}
                  </h3>
                  <div>
                    <p>
                      <PaidText text={m.p} paid={m.paid} />
                      {m.pii && <PiiMark />}
                      {m.after}
                    </p>
                    <span className="tier">Runs at: {m.tier}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section>
          <div className="wrap sec-head">
            <span className="eyebrow">The trust feature</span>
            <h2>The coverage ledger: we show you what we didn&apos;t check.</h2>
            <p>
              An unstated limitation reads as a clean bill of health. Most reports go quiet about what they skipped.
              Every Harvey report carries a coverage ledger instead — each module, its status, and the reason if it
              couldn&apos;t run. A module that couldn&apos;t run is listed as &quot;Not run&quot; with its reason, never
              silently dropped.
            </p>
          </div>
          <div className="wrap narrow">
            <div className="ledger">
              {sampleModules.map((m) => (
                <div className="ledger-row" key={m.module}>
                  <span className="m">
                    {m.module} · {m.name}
                    {m.reason && <span className="why ledger-reason">{m.reason}</span>}
                  </span>
                  <span className={`pill ${LEDGER_PILL[m.status]}`}>{m.statusLabel}</span>
                </div>
              ))}
            </div>
            <p style={{ color: "var(--faint)", fontSize: "14px", fontFamily: "var(--mono)", marginTop: "16px" }}>
              The ledger from our <Link href="/sample-report">sample report</Link>: a source-only run over a synthetic
              app Harvey wrote to test itself. Every module that did not run in full says why.
            </p>
          </div>
        </section>

        <section id="supported-stacks" data-stacks-version={SUPPORTED_STACKS.version}>
          <div className="wrap sec-head">
            <span className="eyebrow">Supported stacks</span>
            <h2>What Harvey can test, stack by stack.</h2>
            <p>
              <b>{STACK_STATUS_LABELS.full}</b> means Harvey&apos;s checks for it run. <b>{STACK_STATUS_LABELS.partial}</b>{" "}
              means some do, and the report names the rest. <b>{STACK_STATUS_LABELS["named-not-assessed"]}</b> means
              Harvey recognises it and your report says plainly that it was not assessed, so a gap never reads as a
              clean result.
            </p>
          </div>
          <div className="wrap">
            {SUPPORTED_STACKS.categories.map((c) => (
              <div className="stack-cat" key={c.id} id={`stacks-${c.id}`}>
                <h3>
                  <PaidText text={c.title} paid={c.paidTitle} />
                </h3>
                <p>
                  <PaidText text={c.summary} paid={c.paidSummary} />
                </p>
                <div className="table-scroll">
                  <table className="cmp stacks">
                    <thead>
                      <tr>
                        <th>Stack</th>
                        <th>Status</th>
                        <th>What you get</th>
                      </tr>
                    </thead>
                    <tbody>
                      {c.items.map((item) => (
                        <tr key={item.name}>
                          <td>{item.name}</td>
                          <td>
                            <span className={`pill ${STACK_PILL[item.status]}`}>{STACK_STATUS_LABELS[item.status]}</span>
                          </td>
                          <td>
                            <PaidText text={item.note} paid={item.paidNote} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section>
          <div className="wrap sec-head">
            <span className="eyebrow">Prove it, don&apos;t flag it</span>
            <h2>The live pen-test, explained.</h2>
          </div>
          <div className="wrap">
            <div className="prose">
              <p>
                Static analysis can tell you a policy <i>looks</i> like it lets the wrong user in. It can&apos;t tell you
                whether it actually does — that depends on how your auth, your policies, and your queries interact at
                runtime. So on the Full audit, Harvey stops guessing and tests it.
              </p>
              <ol>
                <li>
                  <b>We stand up a copy of your stack.</b> Harvey provisions its own local Supabase — or plain
                  Postgres for a Prisma app — applies your migrations, and boots your app. The stand-up makes no contact
                  with your production environment.
                </li>
                <li>
                  <b>We seed two tenants and two users.</b> Two separate accounts with separate data, exactly like two
                  real customers.
                </li>
                <li>
                  <b>We try to cross the boundary.</b> Signed in as user A, Harvey runs the cross-tenant matrix against
                  your live REST and GraphQL APIs and your app&apos;s API routes, plus auth-attack and service-seam
                  probes — attempting to read and write data that belongs to user B. API routes are found from your
                  source on Next.js; on any other framework, Harvey attacks the routes in an OpenAPI description you
                  provide.
                </li>
                <li>
                  <b>The finding is the evidence.</b> If the boundary holds, we record that it holds. If it doesn&apos;t,
                  the report shows the actual row we retrieved that we never should have been able to see. Proof, not a
                  warning.
                </li>
                <li>
                  <b>And we record what we stood up.</b> A local copy built from your code and migrations is not your
                  production configuration, so every run states what was reconstructed, from which commit, and which
                  access paths it did not exercise. You get the boundary of the evidence along with the evidence.
                </li>
              </ol>
              <p>
                This is the work that a source-only &quot;vibe-code audit&quot; structurally cannot do, and it&apos;s the
                only tier that carries pen-test language. It&apos;s reserved for the Full audit because standing up and
                attacking a running copy of your stack is the expensive, high-value work.
              </p>
            </div>
          </div>
        </section>

        <section className="final">
          <div className="wrap">
            <span className="eyebrow" style={{ justifyContent: "center" }}>
              Start free
            </span>
            <h2 style={{ marginTop: "16px" }}>See the real state of your codebase.</h2>
            <div className="hero-cta">
              <Link href="/#scan" className="btn btn-primary">
                Run the free scan →
              </Link>
              <a href="/sample-report" className="btn btn-ghost">
                See a sample report
              </a>
            </div>
            <p className="trust">Source-only, no credentials, yours to keep.</p>
          </div>
        </section>

        <ClaimFootnotes paid pii />
      </main>
      <SiteFooter />
    </>
  );
}
