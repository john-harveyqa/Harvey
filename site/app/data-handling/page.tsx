import type { Metadata } from "next";
import Link from "next/link";
import SiteHeader from "../components/SiteHeader";
import SiteFooter from "../components/SiteFooter";
import { AUDIT_PREREQUISITES } from "../../../src/audit-prerequisites";

// The credential kinds the free scan reports as "found, not tested" without testing them, in the scanner's own words
// (freeScanCredentialTesting() in src/scan/trufflehog-verification-policy.ts). Written out here rather than imported,
// so a change to what the scanner tests fails site/app/claim-marks.test.ts until this page is re-read.
const FREE_SCAN_UNTESTED = [
  "database connection strings and logins",
  "message-queue (AMQP) logins",
  "FTP logins",
  "LDAP directory logins",
  "web addresses that carry a username and password",
  "tokens for a server whose address your code names (self-hosted Atlassian, Vault, Portainer, Metabase, container registries)",
  "credentials whose test fetches an address written inside them (JSON Web Tokens, Google Cloud credential files)",
  "vendor keys whose address pattern also accepts a host outside the vendor's domain",
];

export const metadata: Metadata = {
  title: "Data Handling — Harvey",
  description:
    "What Harvey does with your repo and database access: read-only by default, no production contact on the free scan, local-only stand-up for the pen-test, and clear retention and deletion commitments.",
  alternates: { canonical: "/data-handling" },
  openGraph: {
    title: "Data Handling — Harvey",
    description: "Read-only by default. No production contact on the free scan. Clear retention and deletion.",
    url: "https://harvey-qa.com/data-handling",
    type: "article",
  },
};

export default function DataHandling() {
  return (
    <>
      <SiteHeader />
      <main>
        <div className="hero page-hero">
          <div className="wrap">
            <span className="crumb">
              <Link href="/">Harvey</Link> / Data handling
            </span>
            <span className="eyebrow" style={{ marginTop: "14px" }}>
              Trust &amp; ethics
            </span>
            <h1>What Harvey does with your access.</h1>
            <p className="lede">
              An audit means handing an outsider your code, and sometimes a read of your data. That only works on trust,
              and trust needs specifics. Here is exactly what each tier can touch, what we keep, and how to get it
              deleted.
            </p>
            <p className="policy-meta">Last updated: 2026-12-24</p>
          </div>
        </div>

        <section>
          <div className="wrap">
            <div className="answer-first">
              The free scan needs only read access to your source — no database, no credentials, no contact with your
              production environment. Paid tiers add a <b>read-only</b> connection to your database; nothing Harvey does
              writes to, modifies, or takes your production systems offline. The live pen-test runs against a copy Harvey
              stands up on its own machines, never against your production. Every scan, the free one included, does
              send some data out: your dependency names and versions to public vulnerability and package databases.
              Testing whether a credential found in your code still works is off unless you agree to it; if you
              agree, an API key or token the scan finds is sent to the vendor that issued it. Each report states what
              that run sent. Even with your agreement, the free scan does not test a database login, or any other credential whose test would connect to a
              server named in your code, and opens no connection to such a server. With your agreement, paid audits do test those credentials, by connecting to the server your code names, which can be your own production database.
              Who receives what is listed below.
            </div>

            <div className="prose" style={{ marginTop: "34px" }}>
              <h2>Access by tier</h2>
              <p>Access rises with the tier, and never beyond what the tier needs:</p>
              <ul>
                <li>
                  <b>Free scan — source only.</b> You give us read access to your repository (or a code archive). No
                  database, no API keys, no production contact. We read the code, and send out only what is listed
                  under &quot;Who receives your data&quot; below.
                </li>
                <li>
                  <b>Connected audit — adds a read-only database connection.</b> To verify live state (RLS behavior,
                  Supabase advisors, drift between your deployed schema and your committed migrations, who can read your
                  personal-data columns)
                  we connect to your database <b>read-only</b>.
                  We run queries that read; we never write, alter schema, or change data. If you decline this access, the
                  database-dependent checks are recorded as &quot;not run — no access&quot; in your coverage ledger and
                  the rest of the audit still runs.
                </li>
                <li>
                  <b>Full audit — adds a local stand-up.</b> The live pen-test needs a running app to attack, so Harvey
                  provisions <b>its own local copy</b> of your stack from your code and migrations, seeds test data, and
                  attacks that copy. The pen-test never stands up, attacks or contacts your production environment.
                </li>
              </ul>
              <p>
                On both paid tiers, if you agree to credential testing, every credential found in your code is tested, database and other logins included,
                which means connecting to the server the code names with the credential found there. That server can be
                your own production database or another party&apos;s server. The free scan does not test these logins.
              </p>

              <div id="audit-prerequisites" data-requirements-version={AUDIT_PREREQUISITES.version}>
                <h2>Inputs and permissions we agree before the audit</h2>
                <p>
                  We confirm the capabilities in scope and request only the inputs they need. Send secrets through
                  the agreed expiring, view-limited sharing channel, never through a form or ordinary email.
                  Missing access is recorded in the delivered report alongside the work we could complete.
                </p>
                {AUDIT_PREREQUISITES.requirements.map((requirement) => (
                  <div key={requirement.id} id={`requirement-${requirement.id}`}>
                    <h3>{requirement.capability}</h3>
                    <p><b>What to provide:</b> {requirement.requestedInput}</p>
                    <p><b>Permission boundary:</b> {requirement.accessBoundary}</p>
                    <p><b>If unavailable:</b> {requirement.ifUnavailable}</p>
                    <p><b>How we verify coverage:</b> {requirement.verification}</p>
                  </div>
                ))}
              </div>

              <h2>What we collect, and why</h2>
              <ul>
                <li>
                  <b>Your source code</b> — to run the audit. Held only for the duration of the engagement.
                </li>
                <li>
                  <b>Read-only database output</b> (connected tier) — the results of the read-only checks, not a copy of
                  your whole database. We pull what the specific checks need, not a bulk export.
                </li>
                <li>
                  <b>Your contact details and what you told us</b> (email, repo, any context) when you request a scan —
                  to run the scan and get the report back to you.
                </li>
                <li>
                  <b>Your email address when you ask for the sample report PDF</b> — used once, to email you that PDF.
                  We keep a record of the request (your address and when you asked) so we can help if the PDF does
                  not arrive. Asking for the PDF does not add you to a mailing list, and we do not use the address to
                  contact you about anything else.
                </li>
              </ul>
              <p>
                Harvey does not use your code or data to train models and does not sell it. We share it only with the
                recipients listed under &quot;Who receives your data&quot; below, and each receives only the part named
                there.
              </p>

              <h2>Findings are built to avoid your raw data in the first place</h2>
              <p>
                Two of Harvey&apos;s checks touch the kind of data you&apos;d most want handled carefully, and both are
                built to minimize what they retain:
              </p>
              <ul>
                <li>
                  <b>Data classification (PII/PHI/PCI).</b> By default this check looks at column <i>names, types, and
                  table context</i> — it never reads or stores actual cell values, and the finding it produces records
                  only the column name and inferred category (e.g. &quot;<code>email</code> — PII, high confidence&quot;),
                  never real customer data. A deeper mode, <b>value sampling</b>, is off by default; runs only with
                  your written opt-in. When it is on, on a Connected or Full audit, it reads a bounded sample of values
                  (20 rows per column unless you agree another number) from the columns whose names did not identify
                  them, matches each value in-process on our machine against patterns for email addresses, phone
                  numbers, US Social Security numbers, card numbers and IP addresses, and records only the category
                  and how many sampled values matched. The values themselves are not sent anywhere, stored or logged.
                </li>
                <li>
                  <b>Credential/secret scanning.</b> By default no credential the scan finds is tested or sent anywhere,
                  and each one is reported as &quot;found, not tested&quot;. If you agree to credential testing, then
                  when the free scan finds an API key or token, it tests it against
                  the vendor that issued it (see below). It does not test a credential whose test would connect to a
                  server your code names, or to an address written in the credential itself; it reports each one as
                  &quot;found, not tested&quot;, and the free scan opens no connection to a server named in your code.
                  The free scan does not test:
                  <ul data-free-scan-untested>
                    {FREE_SCAN_UNTESTED.map((kind) => (
                      <li key={kind}>{kind}</li>
                    ))}
                  </ul>
                  On a paid audit where you agree to credential testing, those are tested too, by connecting to the server your code names with the credential
                  found, which can be your own production database or another party&apos;s server. Either way the
                  finding stores a redacted excerpt (a short prefix plus a length, e.g.{" "}
                  <code>sk_live_51Q…[redacted, 44 chars]</code>) — enough to confirm and locate the match, never the
                  usable secret itself.
                </li>
              </ul>

              <h2 id="who-receives-your-data">Who receives your data</h2>
              <p>
                The audit&apos;s tools run on machines under our operator&apos;s direct control, and your code stays there
                except for the parts listed here. This is everyone outside Harvey that receives data from your
                engagement, and what each receives:
              </p>
              <ul>
                <li>
                  <b>Anthropic (Claude)</b> — on paid audits, the AI review pass runs in Claude, so Anthropic receives
                  the source code under review. If your engagement uses the optional AI step of data classification,
                  Anthropic also receives your column names, types and table names, never the values in them.
                </li>
                <li>
                  <b>The OSV vulnerability database and the npm registry</b> — in every scan, the names and versions of
                  your dependencies, to look up known vulnerabilities and to check each package against what the
                  registry published. Not your source code.
                </li>
                <li>
                  <b>The vendor that issued an API key or token</b> — only if you agree to credential testing, in any scan, when something in your code, its
                  git history or its built output looks like a live API key or token, the scan tests it against the
                  vendor that issued it, so that vendor receives the key or token.
                </li>
                <li>
                  <b>The server your code names</b> — on paid audits only, and only if you agree to credential testing, when your code holds a database, FTP or other
                  login, or another credential the free scan does not test (listed above), Harvey tests it by connecting
                  to the server the code names with that credential, so that server receives the login. It can be your own production database or another
                  party&apos;s server. The free scan does not test these logins; it reports them as &quot;found, not
                  tested&quot;.
                </li>
                <li>
                  <b>Supabase</b> — on a Connected or Full audit of a hosted Supabase project, Harvey calls
                  Supabase&apos;s management API for your own project, with the access you grant, to read its
                  configuration, security advisors and database catalog through read-only queries.
                </li>
                <li>
                  <b>Your issue tracker</b> — if you buy the findings-to-tickets add-on, the text of each finding
                  (title, severity, impact, location, evidence and fix) is filed in the tracker you choose: GitHub, Jira,
                  Linear, GitLab or Azure DevOps.
                </li>
                <li>
                  <b>Resend</b> — our transactional email provider delivers scan requests and sample-report PDF
                  requests, so it processes your email address and what you entered in the form.
                </li>
                <li>
                  <b>Vercel</b> — hosts this website, so it receives your requests to the site, including the forms
                  you submit, and records page views for our site analytics.
                </li>
              </ul>
              <p>We will not add a recipient of your code or data without updating this page.</p>

              <h2>Retention and deletion</h2>
              <ul>
                <li>
                  <b>During the engagement</b> we hold your code and any read-only results only as long as needed to
                  produce and deliver the report.
                </li>
                <li>
                  <b>After delivery</b> our default is to delete the working copy of your code and any database output
                  once the report is delivered and the engagement is closed, retaining only the finished report and
                  routine business records.
                </li>
                <li>
                  <b>On request</b> you can ask us to delete everything we hold about your engagement, including the
                  finished report and your intake details, and we will confirm when it is done.
                </li>
              </ul>
              <p>
                The exact default retention period is being finalized alongside our engagement terms; until it is
                published here, treat &quot;deleted on engagement close unless you ask us to keep the report&quot; as the
                operating commitment.
              </p>

              <h2>Read-only, and reversible</h2>
              <p>
                Every database interaction on the paid tiers is read-only by design. Nothing Harvey runs will write to
                your data, change your schema, or take a system offline. Testing a login found in your code, which happens only with your agreement, means
                connecting to the server it names with that login, which can be your production database (see
                &quot;Who receives your data&quot; above). You can revoke any access you granted the moment
                the engagement ends — and we recommend you do.
              </p>

              <div className="notice">
                <b>Operator / legal review pending.</b> This page describes how Harvey operates and its intended
                commitments. It is not the binding contract. The formal engagement terms, liability terms, and
                data-processing agreement are being prepared as part of setting up the business entity, and will govern
                where they differ. This page will link to them once they exist.
              </div>
            </div>

            <div className="cta-band">
              <div>
                <h3>Questions before you grant access?</h3>
                <p>Start with the free scan — it needs nothing but read access to your code, so you can see the work before deciding on anything deeper.</p>
              </div>
              <div className="btns">
                <Link href="/#scan" className="btn btn-primary">
                  Run the free scan
                </Link>
                <a href="/responsible-disclosure" className="btn btn-ghost">
                  Responsible disclosure
                </a>
              </div>
            </div>
          </div>
        </section>
      </main>
      <SiteFooter />
    </>
  );
}
