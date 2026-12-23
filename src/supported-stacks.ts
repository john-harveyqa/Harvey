// The stacks Harvey can test, as the public site states them (GitLab #2895). site/app/the-audit/page.tsx renders this
// list, site/app/page.tsx summarises it and site/public/llms.txt restates it; site/app/the-audit/supported-stacks.test.ts
// holds the page and llms.txt to it, and src/supported-stacks.test.ts holds every row to the scanner code it describes,
// so a code set that gains or loses a member fails there until this list says so.
//
// Plain data with no imports, on purpose: the site build compiles everything this module imports, and the code sets
// it describes live in modules that read the filesystem and load the TypeScript compiler.

/** `full`: Harvey's checks for this item run. `partial`: some run and the report names the rest. */
export type StackStatus = "full" | "partial" | "named-not-assessed";

export interface StackItem {
  /** The scanner's own identifiers this row stands for (an ORM key, a framework key, a language id). Never rendered. */
  readonly keys: readonly string[];
  readonly name: string;
  readonly status: StackStatus;
  readonly note: string;
  /**
   * Clauses of `note` that only a paid audit delivers (the connected or Full tier), each exactly as `note` writes it.
   * The site puts its paid mark after each one, on /the-audit and in llms.txt.
   */
  readonly paidNote?: readonly string[];
  /**
   * The data layers (ORM keys, `unknown` for none recognised) this row's status and note hold for, where they depend
   * on the data layer. Absent: the row holds on every data layer. Never rendered; the name says it in words.
   */
  readonly dataLayers?: readonly string[];
}

export interface StackCategory {
  readonly id: string;
  readonly title: string;
  readonly summary: string;
  /** Clauses of `title`, and of `summary`, that only a paid audit delivers; as `StackItem.paidNote`. */
  readonly paidTitle?: readonly string[];
  readonly paidSummary?: readonly string[];
  readonly items: readonly StackItem[];
}

export const STACK_STATUS_LABELS: Readonly<Record<StackStatus, string>> = {
  full: "Supported",
  partial: "Partly covered",
  "named-not-assessed": "Named in the report, not assessed",
};

const OTHER_LANGUAGE_NOTE =
  "Files are counted. Hotspot analysis, duplication and secret scanning still run; none of Harvey's own quality or tenant-isolation rules reads this code.";

export const SUPPORTED_STACKS: { readonly version: 1; readonly categories: readonly StackCategory[] } = {
  version: 1,
  categories: [
    {
      id: "languages",
      title: "Languages",
      summary:
        "Harvey's deepest analysis reads JavaScript and TypeScript, where all ten modules run, as far as your data layer and framework below allow. A codebase in another language still gets hotspot analysis, duplication checks and secret scanning, and every file Harvey's own rules do not read is counted and named in the report.",
      // The live pen-test (M2) runs on the Full audit only, so all ten run only on a paid audit.
      paidSummary: ["where all ten modules run"],
      items: [
        {
          keys: ["javascript/typescript", "ts", "tsx", "jsx", "js", "mjs", "cjs", "mts", "cts"],
          name: "JavaScript and TypeScript",
          status: "full",
          note: "All ten modules, including React components written in JSX.",
          paidNote: ["All ten modules"],
        },
        {
          keys: ["python", "Python"],
          name: "Python",
          status: "partial",
          note: "A small set of quality rules, plus hotspots, duplication and secret scanning. Tenant-isolation checks do not read Python, and the report says so.",
        },
        {
          keys: ["go", "Go"],
          name: "Go",
          status: "partial",
          note: "A small set of quality rules, plus hotspots, duplication and secret scanning. Tenant-isolation checks do not read Go, and the report says so.",
        },
        {
          keys: ["rust", "Rust"],
          name: "Rust",
          status: "partial",
          note: "A small set of quality rules, plus hotspots, duplication and secret scanning. Tenant-isolation checks do not read Rust, and the report says so.",
        },
        {
          keys: ["csharp", "c", "cpp", "C#"],
          name: "C#, C and C++",
          status: "named-not-assessed",
          note: OTHER_LANGUAGE_NOTE,
        },
        {
          keys: ["Ruby", "Java", "Kotlin", "PHP", "Elixir", "Scala"],
          name: "Ruby, Java, Kotlin, PHP, Elixir and Scala",
          status: "named-not-assessed",
          note: OTHER_LANGUAGE_NOTE,
        },
        {
          keys: ["Svelte", "Vue", "Astro"],
          name: "Svelte, Vue and Astro component files",
          status: "named-not-assessed",
          note: "Files are counted. The checks that read JavaScript and TypeScript do not parse these component files.",
        },
      ],
    },
    {
      id: "data-layers",
      title: "Data layers and databases",
      summary:
        "Database-level checks (row-level security, grants, the live schema) run only on Supabase projects. Every other data layer, PostgreSQL included, gets no database-level checks: tenant isolation lives in your query code, and Harvey reads the query layers below. A Prisma schema is also read for missing indexes and personal data.",
      // Row-level security and grants are read from your migrations on the free scan; the live schema needs the connected tier.
      paidSummary: ["the live schema"],
      items: [
        {
          keys: ["supabase"],
          name: "Supabase",
          status: "full",
          note: "What each row-level security policy actually allows, exposed schemas, storage and auth settings, and the live pen-test on a local copy.",
          // The live policy review and the Supabase configuration pass are connected-tier; the pen-test is the Full audit.
          paidNote: ["What each row-level security policy actually allows, exposed schemas, storage and auth settings", "the live pen-test on a local copy"],
        },
        {
          keys: ["prisma"],
          name: "Prisma",
          status: "full",
          note: "Checks for a query missing its tenant or owner filter, and personal data mapped from your Prisma schema.",
        },
        {
          keys: ["drizzle"],
          name: "Drizzle",
          status: "partial",
          note: "Tenant checks read Drizzle's query-builder chains. Its relational query API and raw SQL are not read, and the report says so.",
        },
        {
          keys: ["raw-sql"],
          name: "Raw SQL",
          status: "partial",
          note: "Tenant checks cover Express handlers that query PostgreSQL through the pg driver. Queries written any other way are named in the report as not assessed.",
        },
        {
          keys: ["kysely", "typeorm", "sequelize", "knex", "mongoose"],
          name: "Kysely, TypeORM, Sequelize, Knex and Mongoose",
          status: "named-not-assessed",
          note: "Recognised, but no tenant check reads these query layers yet. The rest of the audit still runs.",
        },
      ],
    },
    {
      id: "boundary-frameworks",
      title: "App frameworks (server-to-client boundary checks)",
      summary:
        "The server-to-client boundary module reads each framework's own way of sending data to the browser. Three of its checks read Supabase query shapes, so how far it goes also depends on your data layer. A framework or check it does not model is named in the report as not assessed, never run on a false premise.",
      items: [
        {
          keys: ["next"],
          dataLayers: ["supabase", "unknown"],
          name: "Next.js with Supabase",
          status: "full",
          note: "Every boundary check runs, here and when Harvey recognises no data layer at all. On the Pages Router the checks built on App Router features (Client Components, Server Actions, server-only imports, route caching and segment settings) have nothing to read; data returned whole from getServerSideProps or getStaticProps, browser-only code on the render path and retry loops in API routes are checked.",
        },
        {
          keys: ["next"],
          dataLayers: ["prisma", "drizzle", "kysely", "typeorm", "sequelize", "knex", "mongoose", "raw-sql"],
          name: "Next.js with any other data layer",
          status: "partial",
          note: "Three checks read Supabase query shapes and are named in the report as not assessed: a full database row passed to a Client Component, cache configuration on data-fetching routes, and data-fetching waterfalls. A row returned whole from a Server Action, getServerSideProps or getStaticProps is still checked, and so are the other boundary checks.",
        },
        {
          keys: ["remix", "react-router"],
          name: "Remix and React Router 7",
          status: "partial",
          note: "Action authorization and input validation, and browser-only code on the server render path, on every data layer. Data leaks from loaders and data-fetching waterfalls are checked with Supabase; with another data layer the report names those two as not assessed. The Next.js-specific checks are named as not assessed.",
        },
        {
          keys: ["tanstack-start"],
          name: "TanStack Start",
          status: "partial",
          note: "The same checks as Remix, read through server functions, with the same dependence on your data layer. The Next.js-specific checks are named as not assessed.",
        },
        {
          keys: ["vite"],
          name: "Vite single-page apps",
          status: "partial",
          note: "No server rendering, so the boundary checks do not apply and the report says so. The one check that does apply, a missing root error boundary, runs.",
        },
        {
          keys: ["astro", "sveltekit", "nuxt"],
          name: "Astro, SvelteKit and Nuxt",
          status: "named-not-assessed",
          note: "Recognised, but the boundary checks do not read these frameworks yet.",
        },
      ],
    },
    {
      id: "live-pen-test",
      title: "Live pen-test: what Harvey stands up, and how it finds routes",
      // The whole section is the Full audit's pen-test; the mark on its title covers every row.
      paidTitle: ["Live pen-test"],
      summary:
        "On the Full audit the live pen-test runs against a local copy of your stack that Harvey stands up, never against your production system. It finds the routes to attack from your source on Next.js; on any other framework it attacks the routes in an OpenAPI description you provide.",
      items: [
        {
          keys: ["supabase"],
          name: "Supabase, run locally",
          status: "full",
          note: "Your migrations applied, two tenants seeded, then the REST and GraphQL APIs, storage, auth and sessions attacked; Realtime channels too when you opt in.",
        },
        {
          keys: ["prisma"],
          name: "Prisma on PostgreSQL",
          status: "partial",
          note: "Harvey runs its own PostgreSQL, applies your Prisma migrations, seeds two tenants and tries to cross between them through your app's routes. Auth attacks, injection-exploit confirmation and deleted-data checks do not run on this path; the report lists each as not probed.",
        },
        {
          keys: ["drizzle", "kysely", "typeorm", "sequelize", "knex", "mongoose", "raw-sql"],
          name: "Any other data layer",
          status: "named-not-assessed",
          note: "No stand-up yet. The live pen-test is reported as not run, with the reason.",
        },
        {
          keys: ["app", "pages"],
          name: "Next.js API routes",
          status: "full",
          note: "App Router route handlers and Pages Router API routes are found from your source.",
        },
        {
          keys: ["openapi"],
          name: "An OpenAPI description",
          status: "full",
          note: "For any other server framework, the routes come from an OpenAPI description you supply.",
        },
      ],
    },
    {
      id: "mutation-runners",
      title: "Mutation testing (test quality)",
      // The free scan reads tests statically; running the suite against mutated code is the Full audit.
      paidTitle: ["Mutation testing"],
      summary:
        "Mutation testing breaks your code on purpose and reports which tests still pass. Harvey sets the run up itself for the test runners below, outside your tree; a project that ships its own JSON Stryker configuration is run under it. A Stryker configuration written as JavaScript is not run, because reading it means running your code, and the report says so with the fix.",
      items: [
        { keys: ["vitest"], name: "Vitest", status: "full", note: "Harvey writes the mutation-testing setup for your suite and runs it." },
        { keys: ["jest"], name: "Jest", status: "full", note: "Harvey writes the mutation-testing setup for your suite and runs it." },
        { keys: ["mocha"], name: "Mocha", status: "full", note: "Harvey writes the mutation-testing setup for your suite and runs it." },
        {
          keys: ["node:test"],
          name: "Node's built-in test runner (node:test)",
          status: "partial",
          note: "Harvey runs a project whose test script is a plain node --test command. Every change it makes runs your whole suite, so the run is slower, and the report does not say which test reached which line.",
        },
        {
          keys: ["ava", "tape", "jasmine", "karma", "uvu", "tap", "@japa/runner"],
          name: "AVA, tape, Jasmine, Karma, uvu, node-tap and Japa",
          status: "named-not-assessed",
          note: "Harvey does not set up a mutation run for these. The report says the mutation score was not measured, and why.",
        },
      ],
    },
    {
      id: "end-to-end",
      title: "End-to-end suites graded (Journey Coverage)",
      summary:
        "Journey Coverage grades the end-to-end tests you already have: which user journeys they reach, and whether each one passes, fails, flakes or asserts too little. A suite is run only when your engagement authorises it; otherwise each test is reported as not run.",
      // Finding the suites and the journeys they reach reads source; passing, failing and flaking need the suite run.
      paidSummary: ["whether each one passes, fails, flakes or asserts too little"],
      items: [
        { keys: ["playwright"], name: "Playwright", status: "full", note: "Suites discovered, mapped to journeys and graded.", paidNote: ["and graded"] },
        { keys: ["cypress"], name: "Cypress", status: "full", note: "Suites discovered, mapped to journeys and graded.", paidNote: ["and graded"] },
        { keys: ["webdriverio"], name: "WebdriverIO", status: "full", note: "Suites discovered, mapped to journeys and graded.", paidNote: ["and graded"] },
        { keys: ["vitest-browser"], name: "Vitest Browser", status: "full", note: "Suites discovered, mapped to journeys and graded.", paidNote: ["and graded"] },
        {
          keys: ["nightwatch.conf.js", "testcafe.config.js", "karma.conf.js", "jest-puppeteer.config.js", "puppeteer.config.js"],
          name: "Nightwatch, TestCafe, Karma and Puppeteer",
          status: "named-not-assessed",
          note: "Recognised as an end-to-end suite and reported as not graded.",
        },
      ],
    },
    {
      id: "lockfiles",
      title: "Dependency lockfiles (known vulnerabilities)",
      summary:
        "Known-vulnerability checks read the exact versions your lockfile pins. A lockfile Harvey does not read is listed in the report as not checked, so a missing finding never reads as a clean dependency tree.",
      items: [
        { keys: ["package-lock.json"], name: "npm", status: "full", note: "The versions it pins are checked against the public vulnerability database." },
        { keys: ["pnpm-lock.yaml"], name: "pnpm", status: "full", note: "The versions it pins are checked against the public vulnerability database." },
        { keys: ["yarn.lock"], name: "Yarn", status: "full", note: "The versions it pins are checked against the public vulnerability database." },
        {
          keys: ["bun.lockb", "bun.lock", "npm-shrinkwrap.json"],
          name: "Bun, and npm shrinkwrap files",
          status: "named-not-assessed",
          note: "Not checked for known vulnerabilities.",
        },
        {
          keys: ["requirements.txt", "pyproject.toml", "poetry.lock", "go.mod", "Cargo.toml", "Cargo.lock", "pom.xml", "composer.json", "composer.lock", "Gemfile", "Gemfile.lock", "pubspec.yaml"],
          name: "Python, Go, Rust, Java, PHP, Ruby and Dart dependency files",
          status: "named-not-assessed",
          note: "Not checked for known vulnerabilities.",
        },
      ],
    },
    {
      id: "infrastructure",
      title: "Infrastructure code",
      summary:
        "Harvey checks the Docker Compose files in the repository for container misconfiguration. Other infrastructure code it finds, counts and names as not assessed, so its absence from the findings never reads as a clean result. Live infrastructure is not probed.",
      items: [
        { keys: ["Container image (Dockerfile)"], name: "Dockerfiles", status: "named-not-assessed", note: "Files are counted; their contents are not analysed." },
        { keys: ["Container orchestration (Compose)"], name: "Docker Compose files", status: "full", note: "Checked for privileged containers, added capabilities, disabled confinement, host namespaces, the engine socket and host mounts, exposed database ports, root users, inline credentials and unpinned images." },
        { keys: ["Terraform / OpenTofu"], name: "Terraform and OpenTofu", status: "named-not-assessed", note: "Files are counted; their contents are not analysed." },
        {
          keys: ["Kubernetes manifest", "Kubernetes (Helm chart)"],
          name: "Kubernetes manifests and Helm charts",
          status: "named-not-assessed",
          note: "Files are counted; their contents are not analysed.",
        },
      ],
    },
  ],
};
