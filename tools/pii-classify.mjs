// PII / PHI / PCI data-classification detector (audit module M10) — "detect, don't ask."
//
// Matches DB column NAMES + types (never values) against a dictionary aligned to standard
// taxonomies — Google Cloud DLP infoTypes, Microsoft Presidio entity types, GDPR Art. 9 special
// categories, HIPAA's 18 PHI identifiers, PCI-DSS cardholder/sensitive-auth data — so it's
// privacy-safe and only needs a read-only connection (or a static schema description with the
// same {table_name, column_name, data_type} shape as information_schema.columns).
//
//   pnpm pii-classify --selftest
//   SUPABASE_DB_URL=... pnpm pii-classify                    # inventory a live DB (read-only)
//   SUPABASE_DB_URL=... pnpm pii-classify --protection-statement <file>   # backups and key management from an
//                                                            # attributable operator statement (GitLab #3099; also
//                                                            # PII_PROTECTION_STATEMENT; schema: readProtectionStatement
//                                                            # in src/pii-protection-review-evidence.ts)
//   pnpm pii-classify --schema supabase/migrations           # static schema, no DB needed (#250)
//   pnpm pii-classify --schema before/schema.sql init.sql    # multiple targets (#770), concatenated
//   pnpm pii-classify --schema prisma/schema.prisma          # Prisma DSL, not SQL (#758)
//   pnpm pii-classify --schema <path> --root <audited tree>   # hold every read to that tree (GitLab #2919); without
//                                                            # --root each path is its own tree (a direct operator run)
//
// PAID opt-in semantic layer (#855): add `--semantic` AND set ANTHROPIC_API_KEY to run an LLM
// pass over the columns the name dictionary could not resolve (names/types/table context only —
// never values). Absent either the flag or the key, behavior is exactly the name-based-only path
// above with zero network calls. Model: `--semantic-model <id>` / PII_SEMANTIC_MODEL env,
// default claude-sonnet-5.
//
// VALUE-SAMPLING content tier (#893, LIVE tier only): add `--value-sampling` on a live-DB run to
// read a BOUNDED sample of real cell values from candidate columns and classify them by CONTENT —
// catching regulated data hidden in a generically-named column (a `notes`/`data`/`payload` column
// that actually holds emails/SSNs/cards) that name/type classification is structurally blind to.
// Gated twice (the flag AND a live connection) and OFF by default: a run that doesn't opt in reads
// zero values. Classification is LOCAL — sampled values are pattern-matched in-process and are never
// sent anywhere, persisted, or logged; a finding records the classification + match counts, never a
// raw value. Row cap: `--value-sample-rows N` / PII_VALUE_SAMPLE_ROWS env, default 20.
//
// The --schema path parses `CREATE TABLE` columns straight out of migration SQL (one or more
// targets, each a directory of *.sql files or a single .sql file) via src/migration-sql-parse.ts's
// parseColumns — the same under-extract-rather-than-mis-extract parser the M1 detect-deeper
// classifiers use — so this runs the identical classifier over source-only engagements instead of
// needing a live DB. A target ending in `.prisma` isn't SQL at all — a Prisma app declares its
// schema in `schema.prisma`, not migration files, so that target is handled separately (#758): the
// target's own local Prisma CLI generates the equivalent SQL (`prisma migrate diff --from-empty`),
// which then feeds the SAME parseColumns parser; when the CLI isn't runnable (no local install),
// a lightweight schema.prisma model/field parser (src/prisma-schema-parse.ts) produces the columns
// directly instead.
// Requires `tsx` (the `pnpm pii-classify` script) rather than plain `node`, since it imports a
// TypeScript source file directly.
//
// FP discipline: a name-only dictionary over-matches on its own (see exclusionReason below) —
// every hit goes through an exclusion pass before it's returned, and ambiguous names get "low"
// confidence rather than an assertion, so they're flagged for review, not treated as fact.

import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { clientChildEnv } from "../src/client-child-env.js";
import { readEntriesSafe, readFileInside, RefusedTargetFileError, statSafe, WalkedFolders } from "../src/fs-walk.js";
import { distinctPrinted, printedPath } from "../src/scan/evidence-label.js";
import { parseClassifiableColumns } from "../src/migration-sql-parse.js";
import { piiProtectionFindings, piiProtectionScope } from "../src/pii-protection-review.js";
import { loadProtectionCatalog, protectionScopeClass, reviewSourceEncryptionBoundaries } from "../src/pii-protection-review-catalog.js";
import { loadProtectionEvidence } from "../src/pii-protection-review-evidence.js";
import { parsePrismaSchema } from "../src/prisma-schema-parse.js";
import { environmentCredentialValues, hideDottedPasswdThrough, redactSecrets } from "../src/secret-redact.js";
import { isCliEntryPoint } from "../src/cli-entry-point.js";

const RULES = [
  // --- HIPAA PHI identifiers / GDPR contact & identity PII ---
  [/(^|_)e?mail(_|$)/, "EMAIL", "PII", "high"],
  [/(^|_)(ssn|social_security)(_|$)/, "US_SSN", "SENSITIVE_PII", "high"],
  [/(date_of_birth|(^|_)dob(_|$)|birth_?date)/, "DOB", "PII", "high"],
  [/(^|_)(phone|mobile|telephone|cell)(_|$)/, "PHONE", "PII", "high"],
  [/(^|_)fax(_|$)/, "FAX", "PII", "high"],
  [/(^|_)passport(_|$)/, "PASSPORT", "SENSITIVE_PII", "high"],
  [/(driver_?licen[cs]e|license_number)/, "DRIVERS_LICENSE", "SENSITIVE_PII", "high"],
  // #856: mother's maiden name and security question/answer are identity-verification / account-
  // recovery secrets (knowledge-based auth) — SENSITIVE_PII. Placed before the generic NAME rules so
  // `maiden_name` asserts MAIDEN_NAME (high) rather than falling through to the ambiguous NAME? flag.
  [/(maiden_name|mother_?maiden|mothers_maiden)/, "MAIDEN_NAME", "SENSITIVE_PII", "high"],
  [/(security_question|security_answer|secret_question|secret_answer)/, "SECURITY_QA", "SENSITIVE_PII", "high"],
  // #379: generic national/government-ID catch-all — the identifier shape non-US schemas use
  // (DLP/Presidio ship per-country recognizers; this is the fallback infotype for the rest).
  // Medium, not high: "ID card number" schemes vary widely, so it's a catch-all, not a validated
  // per-country pattern. Deliberately NOT matching bare `id`/`_id` — the compound names are the
  // guard against flooding every PK/FK column.
  [/(national_id|government_id|citizen_id|resident_id|id_card_number)/, "NATIONAL_ID", "SENSITIVE_PII", "medium"],
  [/(medical_record_number|(^|_)mrn(_|$))/, "MEDICAL_RECORD_NUMBER", "PHI", "high"],
  [/(health_plan|insurance_(id|number|policy))/, "HEALTH_PLAN_ID", "PHI", "high"],
  // #378: mac_address/mac_addr and license_plate/plate_number are HIPAA Safe Harbor identifiers
  // #13 (device identifiers) and #12 (vehicle identifiers) the original alternatives missed.
  [/(^|_)(device_id|imei|udid|mac_address|mac_addr)(_|$)/, "DEVICE_ID", "SENSITIVE_PII", "medium"],
  [/(^|_)(vin|vehicle_identification|license_plate|plate_number)(_|$)/, "VEHICLE_ID", "PII", "medium"],
  [/(biometric|fingerprint|retina|iris_scan|face_?id|faceprint|voiceprint)/, "BIOMETRIC", "SENSITIVE_PII", "high"],
  // #378: HIPAA Safe Harbor identifier #17 — full-face photographs and comparable images.
  // Medium, not high: many avatar_url columns are low-sensitivity app furniture, but under
  // HIPAA/GDPR they are worth a review-tier flag rather than silence.
  [/(photo_url|headshot|mugshot|profile_pic(ture)?|avatar_url|face_image|signature_image)/, "PHOTO", "PII", "medium"],
  // --- PCI-DSS cardholder / sensitive authentication data ---
  // CVV/CVC is "sensitive authentication data" — PCI-DSS forbids storing it post-authorization
  // at all; a name match identifies a review priority, not evidence of stored values or a violation.
  [/(^|_)(cvv|cvc|card_verification|card_security_code)(_|$)/, "CVV", "PCI", "high"],
  // #376: PIN/PIN-block and full track/magstripe data are the other two members of PCI-DSS's
  // "sensitive authentication data, never store post-authorization" category CVV belongs to —
  // a name hit retains high potential-sensitivity priority (INFOTYPE_POINT_OVERRIDES scores each Critical
  // alone). Deliberately NO bare `pin` alternative: it collides with `pinned`/`is_pinned`
  // feature-flag naming and India's postal "PIN code", so only compound card/ATM names match.
  [/(^|_)(pin_block|pin_verification|atm_pin|card_pin)(_|$)/, "PIN", "PCI", "high"],
  [/(track_?1|track_?2|track_data|mag_?stripe)/, "TRACK_DATA", "PCI", "high"],
  [/(card_expir|card_exp_(month|year))/, "CARD_EXPIRY", "PCI", "medium"],
  [/(credit_?card|card_number|cc_num|(^|_)pan(_|$)|card_last4|card_brand)/, "CARD", "PCI", "high"],
  [/(^|_)(iban|account_number|routing|swift)(_|$)/, "BANK_ACCT", "PCI", "medium"],
  [/(stripe_customer|payment_method|payment_intent)/, "PAYMENT_REF", "PCI", "medium"],
  [/(wallet_address|crypto_address|btc_address|eth_address)/, "CRYPTO_WALLET", "SENSITIVE_PII", "medium"],
  // --- General PII (Presidio-style) ---
  [/(^|_)(ip|ip_address)(_|$)/, "IP", "PII", "medium"],
  [/(first_name|last_name|full_name|surname|given_name|middle_name)/, "NAME", "PII", "medium"],
  [/(^|_)username(_|$)/, "USERNAME_HANDLE", "PII", "low"],
  // #856: salary/compensation is sensitive personal-financial data; age is a HIPAA quasi-identifier
  // (an exact age >89 is a Safe Harbor identifier). Age is token-bounded so it never fires on `page`,
  // `usage`, `language`, `average`, `image`, `message`, etc.
  [/(^|_)(salary|compensation|annual_income)(_|$)/, "COMPENSATION", "SENSITIVE_PII", "medium"],
  [/(^|_)age(_|$)/, "AGE", "PII", "low"],
  [/(^|_)(address|street|city|zip|postal|postcode)(_|$)/, "ADDRESS", "PII", "medium"],
  [/(latitude|longitude|(^|_)geo|(^|_)lat(_|$)|(^|_)lng(_|$))/, "GEO", "PII", "low"],
  // --- GDPR Art. 9 special categories ---
  [/(political_(affiliation|party)|union_member(ship)?)/, "POLITICAL_OR_UNION", "SENSITIVE_PII", "high"],
  [/(genetic|dna_|genome)/, "GENETIC", "SENSITIVE_PII", "high"],
  // #856: word-bound each concept as a snake_case token and add `orientation` (sexual orientation).
  // Bounding cuts substring FPs; the AMBIGUOUS_TECHNICAL_SUFFIX + UI_ORIENTATION exclusions (below)
  // then clear the token-level FPs boundaries can't (race_id, race_condition, screen_orientation).
  [/(^|_)(gender|ethnicity|ethnic|race|religion|religious|sexual|orientation)(_|$)/, "SPECIAL_CATEGORY", "SENSITIVE_PII", "medium"],
  [/(^|_)(nationality|citizenship)(_|$)/, "NATIONALITY", "SENSITIVE_PII", "medium"],
  // #856: blood_type is genuine PHI — carved out of DESCRIPTOR_SUFFIX_PATTERN's `_type` exclusion
  // (see exclusionReason) so it isn't swallowed the way `record_type`/`email_category` are.
  [/(^|_)blood_?type(_|$)/, "BLOOD_TYPE", "PHI", "high"],
  // #856: word-bound `health` so it matches the concept as a token (mental_health, health_data) and
  // the AMBIGUOUS_TECHNICAL_SUFFIX exclusion then clears health_score/-condition/-count lookalikes.
  [/((^|_)health(_|$)|diagnosis|medical|patient|prescription|(^|_)icd(_|$))/, "HEALTH", "PHI", "high"],
  [/(^|_)name(_|$)/, "NAME?", "PII", "low"], // ambiguous: product/display name — review
  // #233: widened to also catch `tax_number` (`vat_id` was already covered by the `vat`
  // alternative below since it's word-bounded, not literal `tax_id`/`vat`).
  [/(tax_id|tax_number|(^|_)ein(_|$)|(^|_)vat(_|$)|(^|_)nino(_|$))/, "TAX_ID", "SENSITIVE_PII", "medium"],
  // --- Stored credentials/secrets — not PII/PHI/PCI, but its own data-exposure class: a
  // plaintext credential sitting in an app table (readable by any row-level query that isn't
  // locked down) is the M10 headline finding, not the contact PII next to it (ATC dogfood:
  // plaintext `ai_api_key`/`smtp_pass` in `organisations`, readable by any org member via normal
  // RLS). Deliberately narrow: no bare `token` alternative, so single-use capability tokens
  // (invite/share/reset/verify links) never reach these — see the capability-token exclusion
  // below for the one shape that still needs an explicit guard (`password_reset_token`, which
  // contains "password").
  [/(api_?key|client_secret|private_?key|encryption_?key|secret_?key)/, "API_KEY", "SECRET", "high"],
  [/(smtp_pass|(^|_)password(_|$)|(^|_)passwd(_|$))/, "STORED_PASSWORD", "SECRET", "high"],
  [/(access_?token|refresh_?token|auth_?token|session_?token)/, "AUTH_TOKEN", "SECRET", "high"],
];

// Every rule above over-matches on real schemas (validated on ATC — see briefs/audit-modules.md
// M10). These are the observed FP classes: a column *about* an infotype (a descriptor/category
// column, a boolean flag referencing the concept) is not a column *of* that infotype. Checked
// after a dictionary match, before the hit is returned — an excluded name never asserts PII.
const BOOLEAN_FLAG_NAME_PATTERN =
  /(^|_)(is|has|awaiting|needs|requires|pending)_|_(flag|reprompt|required|pending|enabled|requested|consent)(_|$)/;
const INFRA_HEALTH_PATTERN =
  /(^|_)(vendor|service|system|api|db|database|server|infra|upstream|integration|endpoint|app|deployment|pipeline|job|worker|queue)_?health(_|$)/;
// Suffix meaning "a category/type OF the concept," not the concept's value (e.g. email_category,
// address_type). #856: `blood_type` is the one genuine PHI value ending in `_type` — carved out
// below so the exclusion kills `record_type`/`email_category` without swallowing it.
const DESCRIPTOR_SUFFIX_PATTERN = /_(category|type|kind|class)$/;
const DESCRIPTOR_SUFFIX_CARVEOUT = /(^|_)blood_?type$/;
// #856: the ambiguous special-category / health concepts (`race`, `health`, …) are legitimate as a
// token (mental_health, race/ethnicity) but collide with unrelated technical columns — `race_id`
// (an FK), `race_condition` (concurrency), `health_score` (a metric). A clearly-technical suffix on
// one of those infotypes is the FP; word boundaries alone can't catch it (`_id`/`_score` ARE token
// boundaries). Scoped to SPECIAL_CATEGORY/HEALTH so it never suppresses `passport_id`, `ssn_...`, etc.
const AMBIGUOUS_CONCEPT_INFOTYPES = new Set(["SPECIAL_CATEGORY", "HEALTH"]);
const AMBIGUOUS_TECHNICAL_SUFFIX = /_(id|score|condition|count)$/;
// #856: `orientation` genuinely means sexual orientation on HR/dating schemas, but screen/page/
// device/layout orientation is UI furniture — excluded so the bare-`orientation` addition doesn't
// flood every app that stores a display orientation.
const UI_ORIENTATION = /(^|_)(screen|page|device|text|layout|landscape|portrait|display)_orientation(_|$)/;
// #233: an entity's own display name on a table that IS that entity (organizations.name,
// tenants.company_name) is the org's name, not a person's — the NAME/NAME? rules can't tell
// "whose name" a bare `name` column holds without the table it lives on.
const ORG_ENTITY_TABLE_PATTERN = /(^|_)(organi[sz]ations?|orgs?|tenants?|companies|company|workspaces?|teams?)$/;
const NAME_INFOTYPES = new Set(["NAME", "NAME?"]);
// #233: a capability token (invite/share/reset/verify/magic-link) is a single-use authorization
// artifact, not a stored long-lived credential — `password_reset_token` would otherwise match
// STORED_PASSWORD via its "password" substring.
const CAPABILITY_TOKEN_VERB_PATTERN = /(invite|invitation|share|reset|verif|confirm|magic_?link)/;
const CAPABILITY_TOKEN_NOUN_PATTERN = /(token|code|link)/;
const SECRET_INFOTYPES = new Set(["API_KEY", "STORED_PASSWORD", "AUTH_TOKEN"]);

function exclusionReason(column, sqlType, infotype, tableName) {
  if (sqlType && String(sqlType).toLowerCase() === "boolean") {
    return "sql type is boolean — PII/PHI/PCI values aren't booleans, this is a flag referencing the concept";
  }
  if (BOOLEAN_FLAG_NAME_PATTERN.test(column)) return "boolean-flag naming, not a data value";
  if (INFRA_HEALTH_PATTERN.test(column)) return "infra/system health-check naming, not medical health data";
  if (DESCRIPTOR_SUFFIX_PATTERN.test(column) && !DESCRIPTOR_SUFFIX_CARVEOUT.test(column)) {
    return "descriptor suffix — categorizes the concept, isn't the value";
  }
  if (AMBIGUOUS_CONCEPT_INFOTYPES.has(infotype) && AMBIGUOUS_TECHNICAL_SUFFIX.test(column)) {
    return "technical suffix (_id/_score/_condition/_count) on an ambiguous special-category/health term — not the sensitive value";
  }
  if (infotype === "SPECIAL_CATEGORY" && UI_ORIENTATION.test(column)) {
    return "UI display orientation (screen/page/device), not sexual orientation";
  }
  if (NAME_INFOTYPES.has(infotype) && tableName && ORG_ENTITY_TABLE_PATTERN.test(toSnakeCase(tableName))) {
    return "entity display name on an org/tenant/company table — not personal PII";
  }
  if (SECRET_INFOTYPES.has(infotype) && CAPABILITY_TOKEN_VERB_PATTERN.test(column) && CAPABILITY_TOKEN_NOUN_PATTERN.test(column)) {
    return "capability token/link (invite/share/reset/verify) — a single-use authorization artifact, not a stored credential";
  }
  return null;
}

// #233: a bare `number` column only reads as PHONE with table context (a `phone`/`contact`/
// `sms`/`call` table) — on its own it's as likely an order/tracking/account number, so this
// stays out of the name-only RULES dictionary and only fires with that context, at medium
// (review) confidence rather than the high confidence a `phone_number`-named column gets.
const BARE_NUMBER_COLUMN_PATTERN = /^number$/;
const PHONE_CONTEXT_TABLE_PATTERN = /(phone|contact|sms|call|dial)/;

// #233: an opaquely-named column (`value`/`data`/`payload`) on a table that IS a credential/
// config store (BoxyHQ SAML/SSO's `jackson_store.value`) holds an encrypted secret blob a
// name-only matcher otherwise skips entirely — table context is the only signal available.
const OPAQUE_STORE_TABLE_PATTERN = /(_store|_config|_secrets?|_credentials?)$/;
const OPAQUE_STORE_COLUMN_PATTERN = /^(value|data|payload|blob|secret|config)$/;

// #377: denormalizing PII into a jsonb `profile`/`metadata` column instead of first-class columns
// is a common convention (no migration needed to extend — a frequent AI-scaffolded-schema
// shortcut), and a name-only matcher is blind to the nested keys. A jsonb/json column whose name
// matches this denormalization-container vocabulary — on ANY table, unlike the `_store`-scoped
// SECRET rule above — gets a LOW-confidence OPAQUE_JSON_BLOB hit: "review this column's contents
// for nested PII", a flag, never an assertion. Vocabulary rationale: these are the names schemas
// use for catch-all person/entity data containers. Deliberately OUT: bare state/cache/flags names
// (`ui_state`, `feature_flags`) and "any jsonb column" — too aggressive floods every schema that
// legitimately uses jsonb for non-PII settings with noise; this list repeats today's silent miss
// nowhere the container convention applies. Value inspection stays out entirely ("detect, don't
// ask" — names and types only).
const JSON_CONTAINER_TYPE_PATTERN = /^jsonb?$/;
const JSON_CONTAINER_NAME_PATTERN =
  /(^|_)(metadata|profile|details|custom_fields|extra_data|settings|preferences|raw_data|payload|attributes|info)(_|$)/;

// #850: free-text columns (notes/comments/bio/description/body/content) are where regulated data
// hides in real apps, and name-only matching is structurally blind to their VALUES. A text-typed
// column with a narrative-shaped name gets a LOW-confidence FREE_TEXT_REVIEW flag — "review this
// column's contents for unstructured PII/PHI", a flag, never an assertion (mirrors #377's json
// container flag). This is the NAME-based visibility flag so the blind spot appears in the output;
// #855's opt-in semantic pass reasons over names/types/table context but still never reads VALUES.
// The content-reading (value-sampling) tier that DOES read the values landed in #893 (opt-in, live
// tier only — see the VALUE-SAMPLING section below); a FREE_TEXT_REVIEW column is one of its
// candidate inputs. Type-gated (only
// free-text-shaped types) and vocabulary-scoped so it doesn't flag every string column — still
// FP-prone (an email `body`, a product `description`), which is exactly why it's low-confidence
// review, not a classification. Checked LAST, so any higher-signal dictionary/type hit wins first.
const FREE_TEXT_TYPE_PATTERN = /^(text|character varying|varchar|character|char|citext|string)/;
const FREE_TEXT_NAME_PATTERN = /(^|_)(notes?|comments?|bio|description|body|content|remarks?|memo)(_|$)/;

// Review-flag infotypes are surfaced as "look inside this column", never counted as asserted PII —
// they get their own list in the report and stay out of the asserted headline (#377/#850).
const REVIEW_FLAG_INFOTYPES = new Set(["OPAQUE_JSON_BLOB", "FREE_TEXT_REVIEW"]);

/**
 * @typedef {{infotype: string, category: "PII"|"SENSITIVE_PII"|"PHI"|"PCI"|"SECRET", confidence: "high"|"medium"|"low"}} ClassifyResult
 */

// #936: the dictionary and every exclusion below anchor on snake_case word boundaries
// (`(^|_)…(_|$)`), so a camelCase/PascalCase identifier — the Prisma/Drizzle/quoted-identifier
// convention half the Supabase corpus uses — never presents a boundary and slips through
// entirely: `firstName`, `mobilePhone`, `emailAddress`, `taxId`, `dateOfBirth`, `nationalId`
// all classified NONE on carbon's 154-table ERP schema (measured, docs/design/m10-camelcase-
// tokenization.md). Normalising case boundaries to `_` before matching makes those columns
// behave exactly as their snake_case equivalents would — the exclusions gain the same boundary
// too, so `screenOrientation`/`raceId`/`isPinned` stay suppressed. Standard camel→snake with the
// acronym pass so `taxId`→`tax_id` and `APIKey`→`api_key`.
function toSnakeCase(s) {
  return String(s)
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase();
}

/**
 * Classify a single column by name (and, optionally, its SQL type for the exclusion pass and
 * its table name for the handful of checks that need table context to disambiguate). Never
 * inspects data — name/type/table only. Returns null for no match or an excluded false positive.
 * @param {string} column
 * @param {string} [sqlType] e.g. information_schema.columns.data_type
 * @param {string} [tableName] e.g. information_schema.columns.table_name
 * @returns {ClassifyResult|null}
 */
export function classifyColumn(column, sqlType, tableName) {
  const c = toSnakeCase(column);
  for (const [pattern, infotype, category, confidence] of RULES) {
    if (!pattern.test(c)) continue;
    if (exclusionReason(c, sqlType, infotype, tableName)) return null;
    return { infotype, category, confidence };
  }
  if (tableName) {
    const t = toSnakeCase(tableName);
    if (BARE_NUMBER_COLUMN_PATTERN.test(c) && PHONE_CONTEXT_TABLE_PATTERN.test(t)) {
      return { infotype: "PHONE", category: "PII", confidence: "medium" };
    }
    if (OPAQUE_STORE_COLUMN_PATTERN.test(c) && OPAQUE_STORE_TABLE_PATTERN.test(t)) {
      return { infotype: "OPAQUE_ENCRYPTED_STORE", category: "SECRET", confidence: "medium" };
    }
  }
  // #377: checked AFTER the table-scoped opaque-store rule so a `payload` column on a
  // `*_store`/`*_config` table keeps its higher-signal SECRET classification.
  if (sqlType && JSON_CONTAINER_TYPE_PATTERN.test(String(sqlType).toLowerCase()) && JSON_CONTAINER_NAME_PATTERN.test(c)) {
    return { infotype: "OPAQUE_JSON_BLOB", category: "PII", confidence: "low" };
  }
  // #850: last, so any higher-signal dictionary/type/table hit above wins over the free-text flag.
  if (sqlType && FREE_TEXT_TYPE_PATTERN.test(String(sqlType).toLowerCase()) && FREE_TEXT_NAME_PATTERN.test(c)) {
    return { infotype: "FREE_TEXT_REVIEW", category: "PII", confidence: "low" };
  }
  return null;
}

// Severity-weighting: lets a caller (an exposure finding in another module) weight severity by
// WHAT was exposed, not just THAT something was exposed. Category base points, scaled by match
// confidence, summed per distinct infotype on a table. CVV is overridden — PCI-DSS forbids
// storing it post-auth. Critical here is potential sensitivity, not a verified exposure or violation.
const CATEGORY_POINTS = { PII: 1, SENSITIVE_PII: 4, PHI: 6, PCI: 6, SECRET: 6 };
const CONFIDENCE_WEIGHT = { high: 1, medium: 0.6, low: 0.3 };
// #376: PIN and track data share CVV's override — all three are PCI-DSS "sensitive
// authentication data", forbidden to store post-authorization under any circumstance.
const INFOTYPE_POINT_OVERRIDES = { CVV: 12, PIN: 12, TRACK_DATA: 12 };

function pointsFor(hit) {
  const base = INFOTYPE_POINT_OVERRIDES[hit.infotype] ?? CATEGORY_POINTS[hit.category];
  return base * CONFIDENCE_WEIGHT[hit.confidence];
}

// Thresholds: a single high-confidence PHI/PCI hit alone scores 6 → "High"; stacking categories
// (e.g. a table with card number + SSN + health data) pushes past 8 → "Critical". A lone
// ambiguous name (NAME?, low confidence) scores 0.3 → "Low". Labels match src/findings.ts's
// Severity enum so a caller can drop `severity` straight into Finding.severity.
function scoreToSeverity(score) {
  if (score >= 8) return "Critical";
  if (score >= 4) return "High";
  if (score >= 1.5) return "Medium";
  if (score > 0) return "Low";
  return "Info";
}

function tableIdentity(col) {
  const quote = (name) => /^[a-zA-Z_][a-zA-Z0-9_$]*$/.test(name) ? name : `"${name.replaceAll('"', '""')}"`;
  return col.table_schema ? `${quote(col.table_schema)}.${quote(col.table_name)}` : col.table_name;
}

/**
 * Build the per-table data map: table → {columns, infotypes, categories, severityScore,
 * severity, phi, pci}. `columns` matches information_schema.columns shape:
 * {table_schema?, table_name, column_name, data_type}. `resolve` is swappable so classifyWithFallback (below)
 * can merge in semantic hits without duplicating the aggregation logic.
 * @param {{table_name: string, column_name: string, data_type?: string}[]} columns
 * @param {(col: {table_name: string, column_name: string, data_type?: string}) => ClassifyResult|null} [resolve]
 */
export function buildDataMap(columns, resolve = (col) => classifyColumn(col.column_name, col.data_type, col.table_name)) {
  const byTable = new Map();
  for (const col of columns) {
    const hit = resolve(col);
    if (!hit) continue;
    const key = tableIdentity(col);
    if (!byTable.has(key)) byTable.set(key, { columns: [], infotypes: new Map(), ...(col.table_schema ? { schema: col.table_schema, table: col.table_name } : {}) });
    const t = byTable.get(key);
    t.columns.push({ column: col.column_name, ...hit });
    if (!t.infotypes.has(hit.infotype)) t.infotypes.set(hit.infotype, hit);
  }

  const map = Object.create(null);
  for (const [table, t] of byTable) {
    const infotypes = [...t.infotypes.values()];
    const score = infotypes.reduce((sum, h) => sum + pointsFor(h), 0);
    map[table] = {
      ...(t.schema ? { schema: t.schema, table: t.table } : {}),
      columns: t.columns,
      infotypes: infotypes.map((h) => h.infotype),
      categories: [...new Set(infotypes.map((h) => h.category))],
      severityScore: Math.round(score * 10) / 10,
      severity: scoreToSeverity(score),
      phi: infotypes.some((h) => h.category === "PHI"),
      pci: infotypes.some((h) => h.category === "PCI"),
      secret: infotypes.some((h) => h.category === "SECRET"),
    };
  }
  return map;
}

/**
 * Semantic fallback (issue #17 stretch goal, wired by #855) for names the dictionary can't
 * resolve deterministically — obfuscated/custom fields like `contact_handle`, `dob_estimate`.
 * Batches the *names/types only* (never values) of unresolved columns to the injected
 * classifier and expects the same ClassifyResult shape back. The name-based dictionary is
 * ALWAYS the base layer: a dictionary hit is never overridden by a semantic verdict, and a
 * semantic verdict only fills columns the dictionary left null. The default paid/opt-in
 * implementation is createAnthropicSemanticClassifier (below); tests inject fakes so no
 * network call ever runs under `pnpm verify`.
 * @typedef {(columns: {table_name: string, column_name: string, data_type?: string}[]) => Promise<Map<string, ClassifyResult|null>>} SemanticClassifier
 * @param {{table_name: string, column_name: string, data_type?: string}[]} columns
 * @param {SemanticClassifier} [semanticClassifier]
 */
export async function classifyWithFallback(columns, semanticClassifier) {
  if (!semanticClassifier) return buildDataMap(columns);
  const unresolved = columns
    .filter((col) => !classifyColumn(col.column_name, col.data_type, col.table_name))
    .map((col) => ({ table_name: tableIdentity(col), column_name: col.column_name, data_type: col.data_type }));
  if (unresolved.length === 0) return buildDataMap(columns);

  const semanticHits = await semanticClassifier(unresolved);
  return buildDataMap(columns, (col) => {
    const dictHit = classifyColumn(col.column_name, col.data_type, col.table_name);
    if (dictHit) return dictHit;
    const semanticHit = semanticHits.get(`${tableIdentity(col)}.${col.column_name}`);
    return semanticHit ? { ...semanticHit, source: "semantic" } : null;
  });
}

// --- #855: the real semantic classifier — PAID, OPT-IN ONLY -------------------------------
//
// Gated twice: the CLI only builds it when BOTH `--semantic` is passed AND ANTHROPIC_API_KEY is
// set (resolveSemanticClassifier). Absent either, no classifier exists and classifyWithFallback
// takes the name-based-only path — byte-identical to pre-#855 behavior, zero network calls.
// Privacy posture matches the rest of this module ("detect, don't ask"): only column NAMES,
// declared TYPES, table names, and sibling column names are sent — never data values. A semantic
// verdict is a review-tier guess, never an assertion: confidence is clamped to low/medium ("high"
// stays reserved for deterministic dictionary matches), and dataMapToFindings tags each
// semantic-sourced column so the report shows which classifications came from the LLM pass.

export const DEFAULT_SEMANTIC_MODEL = "claude-sonnet-5";
const ANTHROPIC_VERSION = "2023-06-01";
const SEMANTIC_BATCH_SIZE = 100;
const SEMANTIC_MAX_SIBLINGS = 30;
const SEMANTIC_CATEGORIES = new Set(["PII", "SENSITIVE_PII", "PHI", "PCI", "SECRET"]);
const SEMANTIC_INFOTYPE_SHAPE = /^[A-Z0-9_?]{2,64}$/;

const SEMANTIC_SYSTEM_PROMPT = `You are a data-classification reviewer inside a database-schema audit (PII/PHI/PCI/stored-secret detection). You receive a JSON array of columns a deterministic name-dictionary could NOT classify. For each column, decide — from its name, declared SQL type, table name, and sibling column names ONLY (no data values are available) — whether it likely stores personal data (PII), sensitive personal data (SENSITIVE_PII), health data (PHI), payment-card data (PCI), or a stored credential/secret (SECRET). Pay particular attention to obfuscated or nonstandard names (contact_handle, dob_estimate), generically-named columns whose table context implies regulated data, and free-text/json/unknown-typed columns whose name+context suggests they hold such data.

Respond with ONLY a JSON array — no prose, no markdown fences. Include one entry per input column that likely holds regulated data and OMIT columns that do not:
[{"table": "<table_name>", "column": "<column_name>", "infotype": "<UPPER_SNAKE label, e.g. EMAIL, DOB, HEALTH>", "category": "PII|SENSITIVE_PII|PHI|PCI|SECRET", "confidence": "low|medium"}]

Be conservative — this audit treats a semantic verdict as a review flag, never an assertion. When in doubt, omit the column or use "low".`;

// Strict-shape parse of the model's JSON verdicts. Anything malformed at the envelope level
// throws (an opted-in pass that produced garbage must fail loud, not silently classify nothing);
// individual entries outside the allowed shape are dropped — a bad verdict never enters the map.
function parseSemanticVerdicts(text) {
  const start = text.indexOf("[");
  const end = text.lastIndexOf("]");
  if (start < 0 || end <= start) throw new Error(`semantic classifier: model response contained no JSON array: ${text.slice(0, 200)}`);
  const entries = JSON.parse(text.slice(start, end + 1));
  if (!Array.isArray(entries)) throw new Error("semantic classifier: model response was not a JSON array");
  const hits = new Map();
  for (const e of entries) {
    if (!e || typeof e.table !== "string" || typeof e.column !== "string") continue;
    if (!SEMANTIC_CATEGORIES.has(e.category)) continue;
    if (typeof e.infotype !== "string" || !SEMANTIC_INFOTYPE_SHAPE.test(e.infotype)) continue;
    // "high" is reserved for deterministic dictionary matches — a semantic guess caps at medium,
    // and anything other than an explicit medium/high coerces to low (the conservative floor).
    const confidence = e.confidence === "medium" || e.confidence === "high" ? "medium" : "low";
    hits.set(`${e.table}.${e.column}`, { infotype: e.infotype, category: e.category, confidence });
  }
  return hits;
}

/**
 * Builds a SemanticClassifier that calls the Anthropic Messages API via built-in fetch (no SDK —
 * deliberately dependency-free, see #855). `allColumns` supplies sibling-column context; `fetchImpl`
 * is injectable so tests never touch the network. Throws on any API/parse failure — an opted-in
 * semantic pass that can't run is an error, never a silent downgrade to name-based-only.
 * @param {{apiKey: string, model?: string, allColumns?: {table_name: string, column_name: string}[], fetchImpl?: typeof fetch, baseUrl?: string}} opts
 * @returns {SemanticClassifier & {model: string}}
 */
export function createAnthropicSemanticClassifier({
  apiKey,
  model = DEFAULT_SEMANTIC_MODEL,
  allColumns = [],
  fetchImpl = globalThis.fetch,
  baseUrl = "https://api.anthropic.com",
} = {}) {
  if (!apiKey) throw new Error("createAnthropicSemanticClassifier requires an apiKey — the semantic pass never runs without one (#855)");
  const siblingsByTable = new Map();
  for (const col of allColumns) {
    if (!siblingsByTable.has(col.table_name)) siblingsByTable.set(col.table_name, []);
    siblingsByTable.get(col.table_name).push(col.column_name);
  }

  const classifier = async (unresolved) => {
    const hits = new Map();
    for (let i = 0; i < unresolved.length; i += SEMANTIC_BATCH_SIZE) {
      const items = unresolved.slice(i, i + SEMANTIC_BATCH_SIZE).map((col) => ({
        table: tableIdentity(col),
        column: col.column_name,
        sql_type: col.data_type ?? null,
        sibling_columns: (siblingsByTable.get(col.table_name) ?? [])
          .filter((c) => c !== col.column_name)
          .slice(0, SEMANTIC_MAX_SIBLINGS),
      }));
      const res = await fetchImpl(`${baseUrl}/v1/messages`, {
        method: "POST",
        headers: { "x-api-key": apiKey, "anthropic-version": ANTHROPIC_VERSION, "content-type": "application/json" },
        body: JSON.stringify({
          model,
          max_tokens: 8192,
          system: SEMANTIC_SYSTEM_PROMPT,
          messages: [{ role: "user", content: JSON.stringify(items) }],
        }),
      });
      if (!res.ok) throw new Error(`semantic classifier: Anthropic API ${res.status} — ${await res.text()}`);
      const msg = await res.json();
      if (msg.stop_reason === "refusal") throw new Error("semantic classifier: the model refused the classification request");
      const text = (msg.content ?? [])
        .filter((b) => b.type === "text")
        .map((b) => b.text)
        .join("");
      for (const [key, hit] of parseSemanticVerdicts(text)) hits.set(key, hit);
    }
    return hits;
  };
  classifier.model = model;
  return classifier;
}

/**
 * The CLI's double gate (#855): returns the fetch-based classifier ONLY when the run explicitly
 * opted in with `--semantic` AND ANTHROPIC_API_KEY is set. Anything less returns null and the
 * caller takes exactly today's name-based-only path — no network call is possible. Opting in
 * without a key is disclosed on stderr (fail loud) but still downgrades per the product decision
 * that the free tier must never require a key. Model: `--semantic-model <id>`, else
 * PII_SEMANTIC_MODEL, else claude-sonnet-5.
 * @param {{argv?: string[], env?: Record<string, string|undefined>, allColumns?: {table_name: string, column_name: string}[]}} opts
 */
export function resolveSemanticClassifier({ argv = process.argv, env = process.env, allColumns = [] } = {}) {
  if (!argv.includes("--semantic")) return null;
  const apiKey = env.ANTHROPIC_API_KEY;
  if (!apiKey) {
    console.error("⚠ --semantic requested but ANTHROPIC_API_KEY is not set — semantic pass skipped; name-based classification only (#855).");
    return null;
  }
  const i = argv.indexOf("--semantic-model");
  const flagModel = i >= 0 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : undefined;
  return createAnthropicSemanticClassifier({ apiKey, model: flagModel ?? env.PII_SEMANTIC_MODEL ?? DEFAULT_SEMANTIC_MODEL, allColumns });
}

// #436: the data-map → report-schema Finding[] mapper, shared by the schema and live paths, so
// M10's classification reaches the engagement doc instead of dying in a console summary. One
// finding per PII/PHI/PCI-bearing table; severity is the table's scoreToSeverity label;
// confidence is always "Review" — name/type classification is heuristic on BOTH tiers (the tier
// changes what the schema evidence is, not the classification method), so a hit is a triage
// input, never an assertion. #377's OPAQUE_JSON_BLOB review flags are surfaced as a distinct
// "review for nested PII" sentence, never blended into the classified-column claim.
const SEVERITY_VALUE = { Critical: 5, High: 4, Medium: 3, Low: 2, Info: 1 };
const PCI_NEVER_STORE = new Set(["CVV", "PIN", "TRACK_DATA"]);

/**
 * @param {ReturnType<typeof buildDataMap>} dataMap
 * @param {{tier: "schema"|"live"}} opts
 */
export function dataMapToFindings(dataMap, { tier }) {
  // #853: state the scope so the divergence between tiers is visible, not silent — the live path
  // reads information_schema (includes views) but only the `public` schema; the static path parses
  // CREATE TABLE + ALTER TABLE ADD COLUMN but not views/matviews/generated columns.
  const source =
    tier === "live"
      ? "live pg_catalog names/types inventory (read-only) in the configured authorized product schemas; exact examined/unexamined counts and limitations are in M10-PROT-00"
      : "static migration-SQL schema parse (no DB connection), CREATE TABLE + ALTER TABLE ADD COLUMN columns only — views, materialized views, and generated columns are not parsed on this tier";
  const tables = Object.keys(dataMap).sort(
    (a, b) => dataMap[b].severityScore - dataMap[a].severityScore || a.localeCompare(b),
  );
  return tables.map((table, i) => {
    const t = dataMap[table];
    const asserted = t.columns.filter((c) => !REVIEW_FLAG_INFOTYPES.has(c.infotype));
    const reviewFlags = t.columns.filter((c) => REVIEW_FLAG_INFOTYPES.has(c.infotype));
    const jsonFlags = reviewFlags.filter((c) => c.infotype === "OPAQUE_JSON_BLOB");
    const freeTextFlags = reviewFlags.filter((c) => c.infotype === "FREE_TEXT_REVIEW");
    const neverStore = t.infotypes.filter((x) => PCI_NEVER_STORE.has(x));
    const compliance = [
      t.phi && "potential PHI — confirm HIPAA applicability",
      t.pci && "potential cardholder/sensitive-authentication data — confirm PCI-DSS applicability",
      t.secret && "potential credentials/secrets — contents, encryption and effective read access are unverified",
    ].filter(Boolean);
    return {
      id: `M10-${String(i + 1).padStart(2, "0")}`,
      title: asserted.length
        ? `Table \`${table}\` has candidate ${t.categories.join("/")} columns (${[...new Set(asserted.map((c) => c.infotype))].join(", ")})`
        : freeTextFlags.length && !jsonFlags.length
          ? `Table \`${table}\` has free-text column(s) to review for unstructured PII/PHI`
          : jsonFlags.length && !freeTextFlags.length
            ? `Table \`${table}\` has JSON container column(s) to review for nested PII`
            : `Table \`${table}\` has free-text and JSON container column(s) to review for PII`,
      severity: t.severity,
      confidence: "Review",
      category: "Data classification",
      taxonomy: "M10 — Data classification (PII/PHI/PCI)",
      location: table,
      status: "Open",
      evidence: [
        `${source}; name/type classification only — no values were read.`,
        asserted.length
          ? `Classified columns: ${asserted.map((c) => `${c.column} → ${c.infotype} (${c.category}, ${c.confidence}${c.source === "semantic" ? ", semantic" : ""})`).join("; ")}.`
          : "",
        jsonFlags.length
          ? `Review for nested PII (flagged, not asserted — #377): ${jsonFlags.map((c) => c.column).join(", ")} — denormalization-container json column(s); inspect their keys.`
          : "",
        freeTextFlags.length
          ? `Review for unstructured PII/PHI (flagged, not asserted — #850): ${freeTextFlags.map((c) => c.column).join(", ")} — free-text column(s) whose values a name-only scan can't see; inspect for names/SSNs/health details.`
          : "",
        `Potential-sensitivity score ${t.severityScore} → ${t.severity}; this priority does not establish stored sensitive values, readable plaintext, an exposure or a compliance violation.`,
      ]
        .filter(Boolean)
        .join(" "),
      impact: [
        asserted.length
          ? `If the candidate columns contain sensitive values and an unauthorized principal can read them, an over-broad read path on \`${table}\` could expose ${t.categories.join("/")} data. Neither contents nor effective access was verified by this classification.`
          : "Container and free-text names identify a content-review gap; sensitive contents and exposure have not been established.",
        compliance.length ? `Compliance surface: ${compliance.join("; ")}.` : "",
        neverStore.length
          ? `Candidate sensitive-authentication fields (${neverStore.join(", ")}) require review of actual contents, authorization lifecycle and applicable retention requirements. Column names alone do not establish post-authorization storage or a PCI-DSS violation.`
          : "",
      ]
        .filter(Boolean)
        .join(" "),
      fix: [
        "Confirm the candidate classification and data need, then verify the table's effective RLS/grants and protection controls for the owning tenant/user.",
        neverStore.length ? "Confirm whether these columns contain sensitive authentication data and retain it after authorization; if prohibited retention is established, remove that retained data and prevent its collection or retention." : "",
        t.secret ? "Review whether the candidate fields contain credentials, encrypted values or references; if readable credentials are confirmed, evaluate secret management and encryption with separated key access." : "",
        jsonFlags.length ? "Inspect the flagged JSON container(s); promote any nested PII to first-class columns so it is classified and protected explicitly." : "",
        freeTextFlags.length ? "Review the flagged free-text column(s) for unstructured PII/PHI; a content-classification pass or structured fields make regulated data visible and protectable." : "",
      ]
        .filter(Boolean)
        .join(" "),
      value: SEVERITY_VALUE[t.severity] ?? 1,
      ease: 3,
      safety: 4,
      mechanical: true,
      precisionTier: "review",
      // #459: lets the renderer give review flags a distinct "review for nested PII" section
      // instead of interleaving them with asserted classification findings.
      reviewFlagOnly: asserted.length === 0 && reviewFlags.length > 0,
      reviewFlagColumns: reviewFlags.map((c) => c.column),
    };
  });
}

// --- #893: value-sampling (content-reading) tier — OPT-IN, LIVE TIER ONLY ----------------------
//
// Everything above classifies by column NAME + declared TYPE (+ table/sibling context on the #855
// semantic path) and never reads a cell. Value-sampling is the axis DSPM tools (BigID/Cyera/
// Nightfall) classify on: it reads a BOUNDED sample of real values from a candidate column and
// classifies by CONTENT, catching regulated data hidden in a generically-named column the name
// dictionary is structurally blind to. Operator ruling 2026-07-26 authorised reading values; it is
// gated twice (resolveValueSampling: the --value-sampling flag AND the live tier) and OFF by
// default, so a run that doesn't opt in reads zero values.
//
// Privacy: classification is LOCAL. Sampled values are matched against the patterns below IN-PROCESS
// and are NEVER sent over the network, persisted, or logged — a result records the CLASSIFICATION
// and the match COUNT ("EMAIL matched 8/20 sampled values"), never a raw value, so a client's actual
// data cannot land in findings.json, the data map, or stderr.

const VALUE_SAMPLE_ROW_CAP = 20; // rows read per candidate column — bounded, LIMIT-capped
const VALUE_SAMPLE_MAX_ROW_CAP = 1000; // upper bound on the --value-sample-rows override
const VALUE_CHAR_CAP = 2000; // each sampled value truncated before scanning (bounds work, not privacy)
const VALUE_MIN_MATCHES = 1; // one real SSN/card/email in a name-blind column is worth a review flag

function luhnValid(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (alt && (d *= 2) > 9) d -= 9;
    sum += d;
    alt = !alt;
  }
  return sum % 10 === 0;
}

// Content detectors run over the TEXT of each sampled value (searched anywhere in the string, so an
// email embedded in a free-text paragraph or a jsonb blob's ::text is caught). Deliberately high-
// signal so a genuinely-non-PII column (product copy, slugs, status text) does not match: the SSN
// and phone patterns require separators, and the card detector additionally requires a Luhn-valid
// number so a 16-digit order/tracking id is not misread as a PAN.
const VALUE_DETECTORS = [
  { infotype: "EMAIL", category: "PII", matches: (v) => /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/.test(v) },
  { infotype: "US_SSN", category: "SENSITIVE_PII", matches: (v) => /\b\d{3}-\d{2}-\d{4}\b/.test(v) },
  { infotype: "IP", category: "PII", matches: (v) => /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/.test(v) },
  { infotype: "PHONE", category: "PII", matches: (v) => /(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/.test(v) },
  {
    infotype: "CREDIT_CARD",
    category: "PCI",
    matches: (v) =>
      (v.match(/\b(?:\d[ -]?){13,19}\b/g) ?? []).some((s) => {
        const d = s.replace(/\D/g, "");
        return d.length >= 13 && d.length <= 19 && luhnValid(d);
      }),
  },
];

/**
 * Classify a bounded array of sampled cell values by CONTENT. Returns the count of scanned (non-null)
 * values and, per matched infotype, how many of them matched — never the values themselves.
 * @param {unknown[]} values
 * @returns {{scanned: number, hits: {infotype: string, category: string, matches: number}[]}}
 */
export function classifySampledValues(values, { valueCharCap = VALUE_CHAR_CAP } = {}) {
  const counts = new Map();
  let scanned = 0;
  for (const raw of values) {
    if (raw === null || raw === undefined) continue;
    const v = String(raw).slice(0, valueCharCap);
    scanned++;
    for (const d of VALUE_DETECTORS) {
      if (!d.matches(v)) continue;
      const cur = counts.get(d.infotype) ?? { category: d.category, matches: 0 };
      cur.matches++;
      counts.set(d.infotype, cur);
    }
  }
  return { scanned, hits: [...counts].map(([infotype, c]) => ({ infotype, category: c.category, matches: c.matches })) };
}

// Only free-text / json-shaped columns can hide unstructured PII; a numeric/date/bool column can't.
const VALUE_SAMPLEABLE_TYPE = /^(text|character varying|varchar|character|char|citext|string|jsonb?)/;

/**
 * The columns worth sampling: those the NAME/TYPE classifier MISSED (no hit), only REVIEW-FLAGGED
 * (free-text / json container), or resolved at LOW confidence — exactly the blind spot value-
 * sampling exists to cover. A column the dictionary already asserts (email, ssn, cvv) is NOT re-
 * sampled: its class is known and reading its values would be gratuitous.
 * @param {{table_name: string, column_name: string, data_type?: string}[]} columns
 */
export function valueSampleCandidates(columns) {
  return columns.filter((col) => {
    if (!col.data_type || !VALUE_SAMPLEABLE_TYPE.test(String(col.data_type).toLowerCase())) return false;
    const hit = classifyColumn(col.column_name, col.data_type, col.table_name);
    if (!hit) return true;
    return REVIEW_FLAG_INFOTYPES.has(hit.infotype) || hit.confidence === "low";
  });
}

/**
 * Sample and content-classify every candidate column via an injected `sampleFn(table, column, cap)`
 * — injectable so tests never need a database and the live sampler (a read-only LIMIT query) is the
 * only value-reading code. A per-column sample failure is counted and skipped, never fatal. Returns
 * counts + classifications only; no raw value ever enters the result.
 * @param {{table_name: string, column_name: string, data_type?: string}[]} columns
 * @param {(table: string, column: string, cap: number) => Promise<unknown[]>} sampleFn
 */
export async function valueSample(columns, sampleFn, { rowCap = VALUE_SAMPLE_ROW_CAP, minMatches = VALUE_MIN_MATCHES, onError } = {}) {
  const candidates = valueSampleCandidates(columns);
  const results = [];
  let errorCount = 0;
  for (const col of candidates) {
    let values;
    try {
      values = await sampleFn(tableIdentity(col), col.column_name, rowCap);
    } catch (err) {
      errorCount++;
      onError?.(col, err);
      continue;
    }
    const { scanned, hits } = classifySampledValues(values);
    const asserted = hits.filter((h) => h.matches >= minMatches);
    if (asserted.length === 0) continue;
    const nameHit = classifyColumn(col.column_name, col.data_type, col.table_name);
    results.push({
      table: tableIdentity(col),
      column: col.column_name,
      dataType: col.data_type,
      scanned,
      nameInfotype: nameHit?.infotype ?? null,
      nameConfidence: nameHit?.confidence ?? null,
      hits: asserted,
    });
  }
  return { candidateCount: candidates.length, sampledCount: candidates.length - errorCount, errorCount, results };
}

/**
 * The gate: with a null `config` the sampler is NEVER called — proving off-by-default reads zero
 * values. resolveValueSampling (below) returns null unless --value-sampling was passed.
 */
export async function runValueSampling(columns, sampleFn, config) {
  if (!config) return null;
  return valueSample(columns, sampleFn, config);
}

/**
 * The opt-in gate, mirroring resolveSemanticClassifier (#855): returns a config ONLY when
 * --value-sampling is present, else null (off by default). Row cap: --value-sample-rows N, else
 * PII_VALUE_SAMPLE_ROWS, else the default — clamped to VALUE_SAMPLE_MAX_ROW_CAP.
 * @param {{argv?: string[], env?: Record<string, string|undefined>}} opts
 */
export function resolveValueSampling({ argv = process.argv, env = process.env } = {}) {
  if (!argv.includes("--value-sampling")) return null;
  const i = argv.indexOf("--value-sample-rows");
  const raw = i >= 0 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : env.PII_VALUE_SAMPLE_ROWS;
  const rowCap = raw && /^\d+$/.test(raw) ? Math.min(Number(raw), VALUE_SAMPLE_MAX_ROW_CAP) : VALUE_SAMPLE_ROW_CAP;
  return { rowCap, minMatches: VALUE_MIN_MATCHES };
}

// A value hit's confidence scales severity: matched in most of the sample → medium, a few → low.
// The finding's own confidence is "Review" regardless — value-sampling is a triage input, like the
// rest of M10, even though it SAW the data.
const valueHitConfidence = (h, scanned) => (scanned > 0 && h.matches * 2 >= scanned ? "medium" : "low");

/**
 * Report-schema findings from a value-sampling result: an M10-VS-00 disclosure row (so a reader
 * knows value-sampling ran, over how many columns, with the redaction guarantee — even on a zero-hit
 * run) plus one M10-VS-nn finding per column whose stored VALUES hold regulated data its NAME did
 * not reveal, calling out any name-vs-values disagreement. Raw values never appear.
 * @param {Awaited<ReturnType<typeof valueSample>>|null} sampling
 */
export function valueSamplingToFindings(sampling) {
  if (!sampling) return [];
  const { candidateCount, sampledCount, errorCount, results } = sampling;
  const disclosure = {
    id: "M10-VS-00",
    // Undeclared on purpose: whether unreadable sampling candidates demote M10 (a threshold or strict) is not ruled yet
    // (GitLab #3062). A class declared only when none are unread would hide that emission from the ratchet's source scan.
    title: `Value-sampling ran over ${sampledCount} candidate column(s) — ${results.length} classified by content`,
    severity: "Info",
    confidence: "N/A",
    category: "Data classification",
    taxonomy: "M10 — Data classification (PII/PHI/PCI)",
    location: "(engagement-wide)",
    status: "Open",
    evidence: `Value-sampling (#893) read a bounded per-column sample of real cell values from ${sampledCount} candidate column(s) whose NAME/TYPE the dictionary missed or only review-flagged, and classified them by content. ${candidateCount} candidate(s) selected, ${errorCount} unreadable and skipped. Classification is LOCAL: sampled values were matched in-process against email/phone/SSN/credit-card/IP patterns and were NOT sent anywhere, persisted, or logged — only the classification and match counts are recorded. [MEASURED — this run's live value-sampling pass.]`,
    impact: results.length
      ? "Each M10-VS-nn finding names a column whose stored VALUES contain regulated data its name did not reveal — the class name-only classification is structurally blind to."
      : "No candidate column's sampled values matched a regulated-data pattern on this run.",
    fix: "Review each M10-VS-nn column; give regulated data a first-class typed/named column so it is classified and protected explicitly.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  };

  const findings = results.map((r, i) => {
    const infos = [...new Set(r.hits.map((h) => h.infotype))];
    const categories = [...new Set(r.hits.map((h) => h.category))];
    const score = r.hits.reduce(
      (sum, h) => sum + pointsFor({ infotype: h.infotype, category: h.category, confidence: valueHitConfidence(h, r.scanned) }),
      0,
    );
    const severity = scoreToSeverity(score);
    const nameSays = r.nameInfotype ? `name classified it ${r.nameInfotype} (${r.nameConfidence})` : "name/type classified it as NONE";
    const disagreement = r.nameInfotype && !infos.includes(r.nameInfotype);
    return {
      id: `M10-VS-${String(i + 1).padStart(2, "0")}`,
      title: `Value-sampling: \`${r.table}.${r.column}\` contains ${infos.join(", ")} by content — ${nameSays}`,
      severity,
      confidence: "Review",
      category: "Data classification",
      taxonomy: "M10 — Data classification (PII/PHI/PCI)",
      location: `${r.table}.${r.column}`,
      status: "Open",
      evidence: `Sampled ${r.scanned} non-null value(s) from \`${r.table}.${r.column}\` (${r.dataType}); content matched: ${r.hits.map((h) => `${h.infotype} in ${h.matches}/${r.scanned}`).join(", ")}. ${disagreement ? `Name vs. values DISAGREE — ${nameSays}, but the values contain ${infos.join(", ")}. ` : ""}Raw values are NOT recorded — classification and match counts only (#893).`,
      impact: `\`${r.table}.${r.column}\` stores ${categories.join("/")} data its column name did not reveal, so any over-broad read path on the table exposes regulated data a name-only inventory would have missed.`,
      fix: "Confirm the content is intended; promote regulated data to a first-class typed column so it is classified and protected explicitly, and scope the table's RLS/grants to the owning tenant/user.",
      value: SEVERITY_VALUE[severity] ?? 1,
      ease: 3,
      safety: 4,
      mechanical: true,
      precisionTier: "review",
    };
  });

  return [disclosure, ...findings];
}

// The live sampler: a read-only, LIMIT-capped SELECT of one column's non-null values, cast to text
// so a jsonb/enum column is scannable. Identifiers are passed through postgres.js's identifier
// escaping (sql(...)), never string-interpolated. This is the ONLY code that reads cell values.
// GitLab #2271: the cast names pg_catalog.text, so a `text` type the client's search_path finds first is never the
// target; the relation is named with its schema. The search_path guard (src/scan/supabase.test.ts) reads this statement.
export function makeLiveSampler(sql, columns) {
  const relations = new Map(columns.map((col) => [tableIdentity(col), col]));
  return async (table, column, cap) => {
    const relation = relations.get(table);
    if (!relation) throw new Error("Sampling relation is outside the authorized inventory");
    const rows = await sql`SELECT ${sql(column)}::pg_catalog.text AS v FROM ${sql(relation.table_schema)}.${sql(relation.table_name)} WHERE ${sql(column)} IS NOT NULL LIMIT ${cap}`;
    return rows.map((r) => r.v);
  };
}

// The live run's first statement: it names nothing, so the session's search_path resolves nothing in it.
export const CONNECT_CHECK_SQL = "select 1";

function flagPath(flag) {
  const i = process.argv.indexOf(flag);
  if (i < 0) return null;
  const value = process.argv[i + 1];
  if (!value || value.startsWith("--")) {
    console.error(`${flag} requires a file path`);
    process.exit(1);
  }
  return value;
}

// --out <path> (#436): write the report-schema Finding[] the orchestrator's M10 probe captures
// (run-audit --findings-out). No --out → console summary only, exactly as before.
// `extra` (#1043) carries the protection verdict rows, which are per-COLUMN judgments rather than
// per-table classifications and so are not derivable from the data map alone.
function writeFindingsOut(dataMap, tier, extra) {
  const outPath = flagPath("--out");
  if (!outPath) return;
  const findings = [...dataMapToFindings(dataMap, { tier }), ...extra];
  writeFileSync(outPath, `${JSON.stringify(findings, null, 2)}\n`);
  console.log(`\n${findings.length} report-schema finding(s) → ${outPath}`);
}

// --scope-out <path> (GitLab #2983): the live tier's scope verdict as data (allowlist source, per-schema status and
// counts, failed reads). Written with JSON.stringify to its own file, never printed, so a schema name or an API
// setting the audited database supplies cannot frame a record in it.
function writeScopeOut(verdict) {
  const outPath = flagPath("--scope-out");
  if (!outPath) return;
  writeFileSync(outPath, `${JSON.stringify(verdict)}\n`);
}

// --data-map-out <path> (#1049): the table→data-class map itself, which the orchestrator feeds to
// the assembler so EVERY module's severities are weighted by the sensitivity of the data they
// touch. Written separately from --out because it is an input to other modules' findings, not a
// finding: the per-table classification findings are a projection of it, not a substitute for it.
function writeDataMapOut(dataMap) {
  const outPath = flagPath("--data-map-out");
  if (!outPath) return;
  writeFileSync(outPath, `${JSON.stringify(dataMap, null, 2)}\n`);
  console.log(`Data map (${Object.keys(dataMap).length} classified table(s)) → ${outPath}`);
}

// Each case is [column, expectedCategory (null = no match), expectedConfidence, sqlType,
// tableName] — sqlType/tableName are only needed by the exclusion/table-context checks below
// and default to undefined when omitted.
function selftest() {
  const cases = [
    ["email", "PII", "high"],
    ["customer_ssn", "SENSITIVE_PII", "high"],
    ["date_of_birth", "PII", "high"],
    ["card_last4", "PCI", "high"],
    ["cvv", "PCI", "high"],
    ["passport_number", "SENSITIVE_PII", "high"],
    ["medical_record_number", "PHI", "high"],
    ["genetic_marker", "SENSITIVE_PII", "high"],
    ["product_name", "PII", "low"],
    ["created_at", null, null],
    ["tenant_id", null, null],
    // named FP cases (issue #17 acceptance)
    ["email_category", null, null],
    ["awaiting_dob_reprompt", null, null],
    ["vendor_health", null, null],
    // #233: tax-ID under-matching
    ["tax_number", "SENSITIVE_PII", "medium"],
    ["vat_id", "SENSITIVE_PII", "medium"],
    // #233: stored credentials/secrets — the ATC dogfood must-not-miss case
    ["ai_api_key", "SECRET", "high"],
    ["smtp_pass", "SECRET", "high"],
    ["access_token", "SECRET", "high"],
    // #233: capability tokens are NOT stored credentials
    ["password_reset_token", null, null, undefined],
    ["invite_token", null, null],
    ["share_token", null, null],
    // #233: org/tenant/company entity-name suppression (table context required)
    ["name", "PII", "low", undefined, "profiles"], // ambiguous elsewhere — still NAME?
    ["name", null, null, undefined, "organizations"],
    ["company_name", null, null, undefined, "tenants"],
    // #233: bare `number` only reads as phone with table context
    ["number", null, null, undefined, "orders"],
    ["number", "PII", "medium", undefined, "contact_numbers"],
    // #233: opaquely-named encrypted secret store (BoxyHQ jackson_store.value)
    ["value", null, null, undefined, "widgets"],
    ["value", "SECRET", "medium", undefined, "jackson_store"],
    // #376: PCI sensitive auth data — PIN block and track/magstripe data
    ["pin_block", "PCI", "high"],
    ["track2", "PCI", "high"],
    ["is_pinned", null, null],
    // #378: HIPAA device/vehicle/image identifiers
    ["mac_address", "SENSITIVE_PII", "medium"],
    ["license_plate", "PII", "medium"],
    ["avatar_url", "PII", "medium"],
    ["has_photo", null, null, "boolean"],
    // #379: generic national/government ID — and bare/FK `id` columns stay out
    ["national_id", "SENSITIVE_PII", "medium"],
    ["id", null, null],
    ["user_id", null, null],
    // #377: jsonb denormalization containers are review-flagged at low confidence; a jsonb
    // column outside the vocabulary, or a vocabulary name on a non-json type, stays silent
    ["profile", "PII", "low", "jsonb", "users"],
    ["metadata", "PII", "low", "jsonb"],
    ["ui_state", null, null, "jsonb"],
    ["profile", null, null, "text"],
    // #850: free-text columns are review-flagged (low) only on a text-shaped type
    ["case_notes", "PII", "low", "text"],
    ["comment", "PII", "low", "varchar"],
    ["bio", "PII", "low", "text"],
    ["notes", null, null], // no type → free-text gate can't fire
    ["notes", null, null, "integer"], // non-text type is not a free-text column
    ["title", null, null, "text"], // outside the narrative vocabulary
    // #856: blood_type PHI (carved out of the _type descriptor exclusion)
    ["blood_type", "PHI", "high"],
    ["patient_blood_type", "PHI", "high"],
    // #856: new dictionary concepts
    ["salary", "SENSITIVE_PII", "medium"],
    ["compensation", "SENSITIVE_PII", "medium"],
    ["age", "PII", "low"],
    ["mothers_maiden_name", "SENSITIVE_PII", "high"],
    ["maiden_name", "SENSITIVE_PII", "high"],
    ["security_question", "SENSITIVE_PII", "high"],
    ["security_answer", "SENSITIVE_PII", "high"],
    ["orientation", "SENSITIVE_PII", "medium"],
    // #856: over-broad-regex FP guards (word boundary + technical-suffix / UI-orientation exclusions)
    ["health_score", null, null],
    ["race_id", null, null],
    ["race_condition", null, null],
    ["screen_orientation", null, null],
    ["page_count", null, null], // age is token-bounded, so this is not AGE
    ["usage", null, null], // age is token-bounded, so this is not AGE
  ];
  let ok = 0;
  for (const [col, cat, conf, sqlType, tableName] of cases) {
    const r = classifyColumn(col, sqlType, tableName);
    const pass = cat === null ? r === null : r && r.category === cat && r.confidence === conf;
    const label = tableName ? `${tableName}.${col}` : col;
    console.log(`${pass ? "PASS" : "FAIL"}  ${label} → ${r ? r.category + "/" + r.confidence : "none"}`);
    if (pass) ok++;
  }
  console.log(`\n${ok}/${cases.length} passed`);
  process.exit(ok === cases.length ? 0 : 1);
}

// #853: scope disclosure printed at the end of every run so a reader never mistakes the tier's
// coverage limits for a clean bill of health.
const SCOPE_NOTE = {
  live: "Scope: configured authorized product schemas; per-schema examined/unexamined counts and protection limits follow in M10-PROT-00.",
  schema: "Scope: CREATE TABLE + ALTER TABLE ADD COLUMN columns only — views, materialized views, and generated columns are not parsed on the static tier (#853).",
};

function report(cols, dataMap, { tier = "schema", unknownType = [], semanticModel = null, valueSampling = null } = {}) {
  const tables = Object.keys(dataMap);
  // #377/#850: review-flag hits ("look inside this column") are not asserted PII — they get their
  // own lists below and stay out of the asserted headline count.
  const reviewFlags = tables.flatMap((t) =>
    dataMap[t].columns.filter((c) => REVIEW_FLAG_INFOTYPES.has(c.infotype)).map((c) => ({ ref: `${t}.${c.column}`, infotype: c.infotype })),
  );
  const hitCount = tables.reduce((n, t) => n + dataMap[t].columns.length, 0) - reviewFlags.length;
  const byCat = {};
  for (const t of tables) for (const c of dataMap[t].categories) byCat[c] = (byCat[c] || 0) + 1;

  console.log(`Scanned ${cols.length} columns. PII-bearing columns: ${hitCount} across ${tables.length} tables.`);
  console.log("Tables touching each category:", JSON.stringify(byCat));
  console.log("\nBy severity:");
  for (const t of tables.sort((a, b) => dataMap[b].severityScore - dataMap[a].severityScore)) {
    console.log(`  ${t} → ${dataMap[t].severity} (${dataMap[t].severityScore}): ${dataMap[t].infotypes.join(", ")}`);
  }
  const jsonRefs = reviewFlags.filter((f) => f.infotype === "OPAQUE_JSON_BLOB").map((f) => f.ref);
  const freeTextRefs = reviewFlags.filter((f) => f.infotype === "FREE_TEXT_REVIEW").map((f) => f.ref);
  if (jsonRefs.length) {
    console.log(`\nReview for nested PII — ${jsonRefs.length} JSON container column(s), flagged not asserted (#377):`);
    for (const f of jsonRefs) console.log(`  ${f} — denormalization-container name on a json/jsonb column; inspect its keys for nested PII`);
  }
  if (freeTextRefs.length) {
    console.log(`\nReview for unstructured PII/PHI — ${freeTextRefs.length} free-text column(s), flagged not asserted (#850):`);
    for (const f of freeTextRefs) console.log(`  ${f} — narrative-shaped free-text column; a name-only scan can't see its values, inspect for names/SSNs/health details`);
  }
  // #855: when the opt-in semantic pass ran, say so — including a zero-hit run, so a reader can
  // tell "LLM reviewed the unresolved names and classified nothing" apart from "never ran".
  if (semanticModel) {
    const semanticRefs = tables.flatMap((t) =>
      dataMap[t].columns.filter((c) => c.source === "semantic").map((c) => `${t}.${c.column} → ${c.infotype} (${c.category}, ${c.confidence})`),
    );
    console.log(`\nSemantic pass (${semanticModel}) reviewed the dictionary-unresolved column names/types — no data values were sent (#855). ${semanticRefs.length} column(s) classified semantically (review-tier, never asserted):`);
    for (const ref of semanticRefs) console.log(`  ${ref}`);
  }
  // #893: when value-sampling ran, say so — including a zero-hit run, so a reader can tell "the
  // content pass read the blind-spot columns and matched nothing" apart from "never ran". Raw
  // values are never printed — only the classification and match counts.
  if (valueSampling) {
    const { candidateCount, sampledCount, errorCount, results } = valueSampling;
    console.log(
      `\nValue-sampling (#893) read a bounded sample of real values from ${sampledCount}/${candidateCount} candidate column(s) — content classification only, no raw values recorded${errorCount ? `; ${errorCount} unreadable` : ""}. ${results.length} column(s) classified by content:`,
    );
    for (const r of results) console.log(`  ${r.table}.${r.column} → ${r.hits.map((h) => `${h.infotype} (${h.matches}/${r.scanned})`).join(", ")}`);
  }
  // #851: fail loud — columns whose SQL type isn't recognized were classified by NAME only, so the
  // type-based signals that couldn't apply are visible rather than the columns silently vanishing.
  if (unknownType.length) {
    console.log(`\n⚠ ${unknownType.length} column(s) had an unrecognized SQL type (enum/custom/char/money/xml/array) — classified by NAME only; jsonb-container and boolean-flag signals could not apply (#851):`);
    for (const c of unknownType) console.log(`  ${c.table_name}.${c.column_name} (type ${c.data_type})`);
  }
  console.log(`\n${SCOPE_NOTE[tier]}`);
  return dataMap;
}

/** Catalog/configuration assessment; no application row values are queried. */
export async function gatherProtectionFacts(sql, options = { schemas: ["public"], schemaSource: "explicit default public; other schemas unassessed" }) {
  return loadProtectionCatalog((query, parameters) => sql.unsafe(query, parameters), options);
}

/**
 * GitLab #3099: the protection checks (views, RPC functions, caller-dependent policies, storage, backups, key management),
 * each catalog read in its own read-only transaction on this session (src/pii-protection-review-evidence.ts).
 */
export async function gatherProtectionEvidence(sql, options) {
  return loadProtectionEvidence((body) => sql.begin((tx) => body((query, parameters) => tx.unsafe(query, parameters))), options);
}

async function protectionReview(dataMap, protection, tier, loadEvidence) {
  if (!protection) {
    const reason = tier === "schema"
      ? "this run classified static schema declarations; effective grants, row policies, deployed configuration and source encryption boundaries were not assessed"
      : "no protection facts were gathered on this run";
    console.log(`\nPII protection: NOT verified — ${reason}.`);
    const source = reviewSourceEncryptionBoundaries({ sourceRoot: flagPath("--source-root") ?? undefined, boundaryManifest: flagPath("--encryption-boundaries") ?? undefined });
    return [piiProtectionScope({ assessed: false, reason: `${reason}. ${source}` })];
  }
  const columns = Object.values(dataMap).flatMap((t) =>
    t.columns.filter((c) => !REVIEW_FLAG_INFOTYPES.has(c.infotype)).map((c) => ({
      schema: t.schema, table: t.table, column: c.column,
      category: c.category, infotype: c.infotype, encrypted: false,
    })),
  );
  const findings = piiProtectionFindings(columns, protection.facts);
  const evidence = loadEvidence ? await loadEvidence(columns) : { checks: [], findings: [] };
  console.log(`\nM10 scope: ${protection.detail}`);
  writeScopeOut({ ...protection.verdict, ...(evidence.checks.length ? { checks: evidence.checks.map(({ id, state, examined, flagged }) => ({ id, state, examined, flagged })) } : {}) });
  const notRun = evidence.checks.filter((c) => c.state === "not-run").map((c) => c.id);
  console.log(`M10 protection checks: ${evidence.checks.map((c) => `${c.id}=${c.state}`).join(", ") || "not gathered"}${notRun.length ? ` (not run: ${notRun.join(", ")})` : ""}. Encryption behavior on application paths is reviewed only from a source-reference manifest (--encryption-boundaries).`);
  console.log(`PII protection review: ${columns.length} classified column(s), ${findings.length} access/protection question(s), ${evidence.findings.length} protection-check finding(s).`);
  return [piiProtectionScope({ assessed: true, detail: protection.detail, columnsChecked: columns.length, unprotected: findings.length, coverage: protectionScopeClass(protection.verdict), checks: evidence.checks }), ...findings, ...evidence.findings];
}

// #855: the shared classify → report → emit tail for both CLI tiers. The semantic pass slots in
// here (behind resolveSemanticClassifier's double gate) so live and schema runs get it identically.
async function classifyReportAndEmit(cols, { tier, unknownType = [], protection = null, valueSampling = null, loadEvidence = null }) {
  const semantic = resolveSemanticClassifier({ allColumns: cols.map((col) => ({ ...col, table_name: tableIdentity(col) })) });
  const dataMap = await classifyWithFallback(cols, semantic ?? undefined);
  report(cols, dataMap, { tier, unknownType, semanticModel: semantic?.model ?? null, valueSampling });
  writeFindingsOut(dataMap, tier, [...await protectionReview(dataMap, protection, tier, loadEvidence), ...valueSamplingToFindings(valueSampling)]);
  writeDataMapOut(dataMap);
}

// GitLab #2344 / #2271: the session is opened as the scan's own is (src/scan/session-tls.ts): at least as strict as the
// operator's PGSSLMODE and PGSSLROOTCERT, refused before any credential is sent when the server does not give that TLS,
// ended with a reason when the server keeps closing the connection before sign-in, and with fetch_types off (the
// driver's own array-type query names `=` through the client's search_path). Both modules are loaded here, on the live
// path only: the environment census holds this tool's import-time code to inert data.
async function inventory() {
  const { default: postgres } = await import("postgres");
  const { endSession, openTlsSession, tlsRefusal } = await import("../src/scan/session-tls.js");
  const { sql, tls } = await openTlsSession(postgres, process.env.SUPABASE_DB_URL ?? "");
  try {
    // Signs in before the catalog reads, which record a failed read as a limitation: a TLS refusal or a server that
    // hangs up is the run's failure, with its reason, not an unavailable schema.
    try { await sql.unsafe(CONNECT_CHECK_SQL); } catch (e) { throw tlsRefusal(sql, e, tls) ?? e; }
    if (!(await inventoryOnSession(sql)).complete) process.exitCode = 1;
  } finally { await endSession(sql); }
}

/**
 * The live run's whole tail on a signed-in session: the catalog read, value sampling, classification, the protection checks
 * and the --out, --scope-out and --data-map-out files, read from this process's arguments and environment as the CLI reads
 * them. `complete` is false when no column was classified or a selected schema was unavailable (the CLI then exits 1).
 * GitLab #3099: exported so the hosted PGlite test drives the CLI's own last step, not a copy of it.
 */
export async function inventoryOnSession(sql) {
  const selected = flagPath("--schemas") ?? process.env.PII_PRODUCT_SCHEMAS;
  const exposed = flagPath("--exposed-schemas") ?? process.env.PII_EXPOSED_SCHEMAS;
  const protection = await gatherProtectionFacts(sql, {
    schemas: (selected ?? "public").split(","),
    schemaSource: selected ? "operator-configured authorized allowlist" : "explicit default public; other schemas unassessed",
    allowlistSource: selected ? "operator" : "default",
    ...(exposed !== undefined && exposed !== null ? { exposedSchemas: exposed.split(",") } : {}),
    sourceRoot: flagPath("--source-root") ?? undefined,
    boundaryManifest: flagPath("--encryption-boundaries") ?? undefined,
  });
  const cols = protection.columns;
  const valueSampling = await runValueSampling(cols, makeLiveSampler(sql, cols), resolveValueSampling());
  const statementPath = flagPath("--protection-statement") ?? process.env.PII_PROTECTION_STATEMENT;
  // 164-R1-1: a view or function is callable over the API only in a schema the API serves; the catalog read already knows
  // that list (the operator's, or pgrst.db_schemas) when the run has it.
  const exposure = protection.facts.apiConfigurationKnown ? { exposedSchemas: protection.facts.exposedSchemas } : {};
  const loadEvidence = (classified) => gatherProtectionEvidence(sql, { schemas: (selected ?? "public").split(","), classified, ...exposure, ...(statementPath ? { statementPath } : {}) });
  await classifyReportAndEmit(cols, { tier: "live", protection, valueSampling, loadEvidence });
  return { complete: cols.length > 0 && !protection.schemas.some((s) => s.status === "unavailable") };
}

/**
 * Classifies every column declared in migration SQL text via src/migration-sql-parse.ts's
 * parseClassifiableColumns — CREATE TABLE (#250) plus ALTER TABLE ADD COLUMN (#852), including
 * columns whose type is outside the recognized SQL_TYPES allow-list (enum/custom/char/…, #851),
 * which are classified by NAME and returned in `unknownType` so the caller can disclose them rather
 * than drop them silently. Under-extract-rather-than-mis-extract: a shape it doesn't recognize
 * yields fewer columns, never a wrong one.
 * @param {string} sql concatenated migration SQL (one or more files)
 * @returns {{columns: {table_name: string, column_name: string, data_type?: string}[], dataMap: ReturnType<typeof buildDataMap>, unknownType: {table_name: string, column_name: string, data_type?: string}[]}}
 */
export function classifyMigrationSql(sql) {
  const { columns, unknownType } = parseClassifiableColumns(sql);
  const all = [...columns, ...unknownType];
  return { columns: all, dataMap: buildDataMap(all), unknownType };
}

/**
 * Classifies a schema.prisma file's declared models directly via the fallback parser (src/prisma-
 * schema-parse.ts), bypassing any Prisma-CLI attempt — the CLI-independent entry point so a test
 * (and CI, with no target Prisma install anywhere) proves the fallback path itself, not just the
 * CLI happy path (#758). columnsFromPrismaSchema (below) is what the real --schema CLI path calls,
 * which tries the CLI first and falls back to this same parser.
 * @param {string} schema raw schema.prisma text
 * @returns {{columns: {table_name: string, column_name: string, data_type?: string}[], dataMap: ReturnType<typeof buildDataMap>}}
 */
export function classifyPrismaSchema(schema) {
  const columns = parsePrismaSchema(schema);
  return { columns, dataMap: buildDataMap(columns) };
}

// #758: the schema.prisma's own project root — Prisma resolves relative to the directory the
// schema lives in, or its parent when the schema sits at the conventional `prisma/schema.prisma`
// location — that's where a target's own `prisma` devDependency would be installed.
function prismaProjectRoot(schemaPath) {
  const dir = dirname(schemaPath);
  return basename(dir) === "prisma" ? dirname(dir) : dir;
}

// Runs the target's OWN locally-installed prisma CLI — never a global or network install — to emit
// the SQL Prisma itself would generate to create this schema from empty, so it feeds the SAME
// CREATE TABLE parser (parseColumns) every SQL-schema target goes through: a Prisma-native table/
// column mapping (@@map/@map, relation scalars resolved to their FK column) beats re-deriving it.
// Returns {sql: null} when the target has no local prisma CLI, the quiet and intended case: the
// caller falls back to the schema.prisma model/field parser instead of failing the classification.
// GitLab #2391: that CLI is the client's own code, so it gets the allowlisted environment and none of
// the operator's (HARVEY_* tokens, SUPABASE_DB_URL on the connected tier). `migrate diff` from an empty
// schema connects to nothing and reads no datasource variable, so nothing is granted. The environment
// is built before the CLI runs, so a malformed HARVEY_CLIENT_ENV_PASSTHROUGH fails the run loudly. A CLI
// that is installed but fails (it may need an engine path or a proxy the allowlist leaves out) returns
// {sql: null, failure: {how, stderr}}, and the caller says so in the output rather than switching parsers silently.
// GitLab #2523: on a host with the client-code sandbox (macOS) the CLI runs under it, as the next-auth mint does: it
// reads the project folder, the packages Prisma loads (packageReadAccess: in the project or a node_modules folder above
// it) and the toolchain, writes only its own run folder, and has no network. A sandbox that cannot be built or did not
// start is a failure with its reason, never a run without one. The sandbox module is loaded here, when a CLI is there to
// run: its module setup builds caches, and the environment census holds this tool's import-time code to inert data.
// 450-S1-1: what the CLI prints becomes the data map and the M10 row, so the project's machine-local state stays unread
// (everything in a `.git` folder, the package manager's own state, every `.env` file).
// 450-R1-2: the CLI starts in a folder Harvey made, never the client's project or Harvey's own working directory, so Prisma
// loads no `prisma.config.ts` or `.env` from its working directory (Prisma 6 reads both there: a config that requires
// DATABASE_URL failed the step the moment the project was the working directory). The schema is named by its absolute
// path, and the CLI finds its own packages from where it is installed.
async function prismaSchemaToSql(givenPath) {
  // Absolute, because the CLI starts in another folder: a relative --schema would name neither the schema nor its CLI there.
  const schemaPath = resolve(givenPath);
  const projectRoot = prismaProjectRoot(schemaPath);
  const bin = join(projectRoot, "node_modules", ".bin", process.platform === "win32" ? "prisma.cmd" : "prisma");
  if (!existsSync(bin)) return { sql: null };
  // Built once before anything starts, so a malformed HARVEY_CLIENT_ENV_PASSTHROUGH fails the step loudly rather than
  // reading as a CLI that failed (the call below builds the same environment with the sandbox's HOME and TMPDIR).
  clientChildEnv(process.env);
  const { ClientSandboxRefusal, clientSandbox, noteUnsandboxed, packageReadAccess, sandboxedClientRun } = await import("../src/client-sandbox.js");
  const sandbox = clientSandbox();
  noteUnsandboxed(sandbox, "M10's schema step (the target's Prisma CLI)");
  let run;
  try {
    const ownState = [realpathSync.native(projectRoot)];
    run = sandboxedClientRun(sandbox, { checkout: projectRoot, checkoutIsRunCopy: false, network: "none", withoutLocalState: ownState, withoutEnvFiles: ownState, ...packageReadAccess(projectRoot, "prisma") }, bin, ["migrate", "diff", "--from-empty", "--to-schema-datamodel", schemaPath, "--script"]);
  } catch (error) {
    if (error instanceof ClientSandboxRefusal) return { sql: null, failure: { how: `it was not started: ${error.message}`, stderr: "" } };
    throw error;
  }
  // Under the sandbox the run folder's TMPDIR is the one folder the CLI may read and write besides the project; with no
  // sandbox a fresh empty folder is made for it.
  const ownDir = run.sandboxed ? undefined : mkdtempSync(join((await import("node:os")).tmpdir(), "harvey-prisma-cli-"));
  try {
    const sql = execFileSync(run.file, run.args, {
      cwd: run.sandboxed ? run.env.TMPDIR : ownDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      env: clientChildEnv(process.env, run.env),
    });
    return sql.trim() ? { sql } : { sql: null, failure: { how: "it exited 0 but printed no SQL", stderr: "", sandboxed: run.sandboxed } };
  } catch (error) {
    const how = typeof error?.status === "number" ? `it exited ${error.status}` : error?.signal ? `it was killed by ${error.signal}` : `it did not start (${error?.code ?? "error"})`;
    return { sql: null, failure: { how, stderr: String(error?.stderr ?? ""), sandboxed: run.sandboxed } };
  } finally {
    run.cleanup();
    if (ownDir) rmSync(ownDir, { recursive: true, force: true });
  }
}

// GitLab #2391: the stderr line run-audit's M10 step (src/audit-runners.ts m10DataMapSources) lifts into
// the M10 row, so a data map the fallback parser built because the target's CLI failed says so there.
const DATA_MAP_SOURCE_PREFIX = "M10-DATAMAP-SOURCE: ";
// GitLab #2919: the stderr line naming each schema link not read (it leaves the target).
const SCHEMA_REFUSED_PREFIX = "M10-SCHEMA-REFUSED: ";

// Columns for a schema.prisma target: the target's local Prisma CLI generating SQL (reusing the
// SQL parser, which now surfaces enum/custom columns via unknownType — #851/#854) when available,
// else the fallback DSL parser (#758) — either way the same {table_name, column_name, data_type}
// shape a SQL-schema target's columns already have, in the {columns, unknownType} envelope.
async function columnsFromPrismaSchema(schemaPath) {
  // GitLab #2919: a schema.prisma link that leaves the project is neither read nor handed to the target's Prisma CLI.
  const root = containmentRoot(prismaProjectRoot(resolve(schemaPath)));
  if (!realPathInside(root, schemaPath)) {
    refuse(root, schemaPath);
    return { columns: [], unknownType: [] };
  }
  const { sql, failure } = await prismaSchemaToSql(schemaPath);
  if (sql) return parseClassifiableColumns(sql);
  if (failure) {
    // Review 384-S2-1: terminal controls stripped, the WHOLE stderr redacted (with the operator's credential values) and
    // its paths made relative before the cut to 240 characters, so a window that starts inside a credential or a path
    // keeps none of it. terminal-text is loaded here, on the failure path only: its module setup reads the temp
    // directory, and the environment census holds this tool's import-time code to inert data.
    const { childOutputText, joinedExcerpt } = await import("../src/terminal-text.js");
    const { heldRedactor, redactTerminalText } = await import("../src/terminal-controls.js");
    const project = prismaProjectRoot(schemaPath);
    // GitLab #2100: the audit redacts this line again, so that second pass runs here too, before a dotted key's value is hidden.
    // The paths are written twice: the first pass can leave one path beside another, which only a second pass reads.
    const held = environmentCredentialValues(process.env);
    const tail = redactTerminalText(failure.stderr, heldRedactor(held, redactSecrets), { ends: true, rewrite: (whole) => childOutputText(childOutputText(whole, project)), cut: (whole) => joinedExcerpt(whole, 240), again: (shown) => redactSecrets(shown, held) });
    console.error(`${DATA_MAP_SOURCE_PREFIX}the data map for ${basename(schemaPath)} was built by Harvey's schema.prisma parser, not the target's own Prisma CLI, which failed: ${tail ? `${failure.how}: ${tail}` : failure.how}. That CLI runs with an allowlisted environment (GitLab #2391) from a folder Harvey made, so it reads no prisma.config.ts or .env of the project; the schema diff connects to nothing and needs no database URL or other credential, so do not pass one: what the CLI reads can reach this report. A setting that is not a credential, such as an engine path, can be passed by naming it in HARVEY_CLIENT_ENV_PASSTHROUGH. ${failure.sandboxed ? "It also runs under the client-code sandbox (GitLab #2523): it reads the project folder (not its .git folder or .env files), the Prisma packages and the toolchain, writes only its own run folder and has no network." : ""}`.trimEnd());
  }
  return { columns: parsePrismaSchema(readFileInside(root, schemaPath)), unknownType: [] };
}

// Reads every *.sql file under `target` (sorted, so migrations apply in filename order) if it's a
// directory, or `target` itself if it's a single .sql file — the same shape src/cli/dry-run.ts's
// readMigrations uses for supabase/migrations/. Recursive (#299): Prisma's migration.sql files
// live one directory deeper than Supabase's (prisma/migrations/<timestamp_name>/migration.sql,
// not supabase/migrations/<timestamp>.sql flat) — a non-recursive readdir silently finds nothing
// there and a Prisma target reads as "no schema input" instead of "found 0 columns", which is a
// different, worse failure than the parser under-extracting.
// GitLab #2919 (the class of #2596): a schema file or folder that leaves the audited tree is never read or descended, so
// no table name from outside the client's tree reaches the findings or the data map. The tree is the real path of
// `--root <dir>` (the runner passes the audited target); a target, and every folder and file under it, is judged against
// it, so a target that is itself a link out, or sits below a folder that is, is refused too. Without --root (a direct run
// by an operator) each target is its own tree: a folder target the folder, a single file its folder, a schema.prisma its
// project. Anything not provably inside is not read. Each refusal is named relative to the tree, percent-encoded so a
// client's file name cannot hold a line break, a control character or a token a reader would parse, a folder with a
// trailing `/`, on stdout as `Not assessed: ...` and one `M10-SCHEMA-REFUSED: <name>` stderr line each. The rule is
// readFileInside's (src/fs-walk.ts); GitLab #2921 unifies the copies of the inside-the-target predicate.
const refusedLinks = new Set();
const refusedSpecial = new Set();
const refusedCostly = new Set();

function containmentRoot(own) {
  const given = flagPath("--root");
  return given ? resolve(given) : own;
}

function realPathInside(root, path) {
  try {
    const rel = relative(realpathSync.native(root), realpathSync.native(path));
    return !(rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel));
  } catch {
    return false;
  }
}

// kind: "outside" (the real path leaves the tree), "not-regular" (a FIFO, socket or device inside it) or "too-long" (a link
// whose chain is too long to follow is on the path, so where it leads was not asked).
function refuse(root, path, folder = false, kind = "outside") {
  const rel = relative(resolve(root), resolve(path));
  const outside = rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);
  const shown = (outside ? basename(path) : rel.split(sep).join("/")) + (folder ? "/" : "");
  ({ outside: refusedLinks, "not-regular": refusedSpecial, "too-long": refusedCostly })[kind].add(shown);
}

// The reader's own kind, never its message text.
const refusalKind = (error) => (error.kind === "costly" ? "too-long" : error.kind === "not-regular" ? "not-regular" : "outside");

function readSchemaSql(target) {
  const st = statSafe(target);
  if (!st) throw new Error(`pii-classify: ${printedPath(target)} does not resolve — missing path or dangling symlink`);
  if (st.isFile()) {
    const root = containmentRoot(dirname(resolve(target)));
    try {
      return readFileInside(root, target);
    } catch (error) {
      if (!(error instanceof RefusedTargetFileError)) throw error;
      refuse(root, target, false, refusalKind(error));
      return "";
    }
  }
  const own = resolve(target);
  const root = containmentRoot(own);
  if (!realPathInside(root, target)) {
    refuse(root, target, true);
    return "";
  }
  const files = [];
  const walked = new WalkedFolders(target);
  const walk = (dir, prefix) => {
    const { entries, costly } = readEntriesSafe(dir);
    // GitLab#4079: a link not followed may be a migration or a folder of them, so it is named whatever it is called.
    for (const name of costly) refuse(root, join(dir, name), false, "too-long");
    for (const entry of entries) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory) {
        // A folder link whose real path leaves the tree is not descended; a directory named `*.sql` (a Prisma
        // migration folder, #1717) is walked, never read as a file.
        if (entry.isLink && !realPathInside(root, entry.path)) refuse(root, entry.path, true);
        else if (walked.enter(entry)) walk(entry.path, rel);
      } else if (entry.name.endsWith(".sql")) files.push(rel);
    }
  };
  walk(target, "");
  return files
    .sort()
    .map((f) => {
      try {
        return readFileInside(root, join(target, f));
      } catch (error) {
        if (!(error instanceof RefusedTargetFileError)) throw error;
        refuse(root, join(target, f), false, refusalKind(error));
        return undefined;
      }
    })
    .filter((text) => text !== undefined)
    .join("\n\n");
}

// #770: every argv entry after --schema up to the next --flag is a target — the M10 probe
// (src/audit-runners.ts) passes more than one when its schema DDL was discovered scattered across
// multiple unconventional locations, so nothing it found is dropped for lack of a single-path CLI.
// A single target (the common case) behaves exactly as before.
function schemaTargets() {
  const start = process.argv.indexOf("--schema") + 1;
  const targets = [];
  for (let i = start; i < process.argv.length && !process.argv[i].startsWith("--"); i++) targets.push(process.argv[i]);
  return targets;
}

// #758: a `.prisma` target is Prisma DSL, not SQL — classified via columnsFromPrismaSchema
// (CLI-generated SQL, falling back to the schema.prisma parser). Returns {columns, unknownType},
// the same envelope parseClassifiableColumns produces for a SQL target (#851/#852).
function columnsForTarget(target) {
  if (target.endsWith(".prisma")) return columnsFromPrismaSchema(target);
  return parseClassifiableColumns(readSchemaSql(target));
}

async function classifyFromSchema() {
  // #893: value-sampling reads real cell values, which only exist on a live connection — a --schema
  // run has none, so opting in here is disclosed as skipped rather than silently ignored.
  if (resolveValueSampling()) {
    console.error("⚠ --value-sampling requires a live database connection (connected tier); a --schema run reads no values — value-sampling skipped (#893).");
  }
  const targets = schemaTargets();
  const missing = targets.filter((t) => !existsSync(t));
  if (targets.length === 0 || missing.length) {
    const detail = missing.length ? ` — ${missing.map(printedPath).join(", ")} does not exist` : "";
    console.error(`Usage: pii-classify --schema <path> [<path> ...] [--root <audited tree>; without it each path is its own tree] (each a supabase/migrations dir, a single .sql file, or a schema.prisma file)${detail}`);
    process.exit(1);
  }
  const results = [];
  for (const target of targets) results.push(await columnsForTarget(target));
  const columns = results.flatMap((r) => r.columns);
  const unknownType = results.flatMap((r) => r.unknownType);
  const all = [...columns, ...unknownType];
  if (refusedLinks.size || refusedSpecial.size || refusedCostly.size) {
    const refused = [...[...refusedLinks].map((name) => [name, "outside"]), ...[...refusedSpecial].map((name) => [name, "not-regular"]), ...[...refusedCostly].map((name) => [name, "too-long"])].sort(([a], [b]) => (printedPath(a) < printedPath(b) ? -1 : printedPath(a) > printedPath(b) ? 1 : 0));
    // GitLab #2800: names are masked as they are printed; two that mask alike are numbered, so both stay counted.
    const shown = distinctPrinted(refused.map(([name]) => name), printedPath);
    const named = refused.map(([, kind], index) => [shown[index], kind]);
    const of = (kind) => named.filter(([, k]) => k === kind).map(([name]) => name);
    if (of("outside").length) console.log(`Not assessed: ${of("outside").length} schema path(s) not read, because their real path leaves the audited tree: ${of("outside").join("; ")}.`);
    if (of("not-regular").length) console.log(`Not assessed: ${of("not-regular").length} schema path(s) not opened, because they are not regular files (a FIFO, a socket or a device): ${of("not-regular").join("; ")}.`);
    if (of("too-long").length) console.log(`Not assessed: ${of("too-long").length} schema path(s) not read, because a link on the way has a chain too long to follow: ${of("too-long").join("; ")}.`);
    // One whole line each; the kind is a second token, absent for "outside" (the first form of the line).
    for (const [name, kind] of named) console.error(`${SCHEMA_REFUSED_PREFIX}${name}${kind === "outside" ? "" : ` ${kind}`}`);
  }
  if (all.length === 0) {
    console.error(`No columns found via ${targets.map(printedPath).join(", ")} — check the path(s) (expects supabase/migrations/*.sql shape, a standalone schema.sql with CREATE TABLE, or a schema.prisma with model declarations).`);
    process.exit(1);
  }
  await classifyReportAndEmit(all, { tier: "schema", unknownType });
}

// #1717: the failure cause reaches stderr and, through run-audit, the client report. Two lines: the
// full redacted message with the first non-node stack frame for the operator, and a SHORT structured
// `M10-CAUSE:` line (error code, the failing function, the file's basename, never an absolute path)
// that m10Schema lifts into the not-assessed reason. The reason is a 200-character tail excerpt that
// the ledger's own trailers and a long path would otherwise push the cause out of.
const CAUSE_TOKEN = /[^A-Za-z0-9_.-]/g;
const STACK_FRAME = /^\s*at (?:async )?([A-Za-z_$][\w$.]*) \((.+?):(\d+):\d+\)$/;
function assessmentFailureLines(error) {
  const message = error instanceof Error ? error.message : String(error);
  const ownFile = basename(fileURLToPath(import.meta.url));
  // The frame that is Harvey's own named code, shown with its file's basename so no machine-local
  // checkout path reaches a client report. Instrumentation that patches fs (the test-deps tracer on
  // main's full run, GitLab #1856) sits above the caller as a named `wrapper` frame, so the first
  // frame in this file is preferred and the first non-node frame is only the fallback.
  const frames = error instanceof Error ? (error.stack?.split("\n") ?? []).map((l) => STACK_FRAME.exec(l)).filter(Boolean) : [];
  const frame = frames.find((m) => basename(m[2]) === ownFile) ?? frames.find((m) => !m[2].startsWith("node:"));
  const fn = frame?.[1];
  const where = frame ? `${fn} ${basename(frame[2]).replace(/[?#].*$/, "")}:${frame[3]}` : undefined;
  // GitLab #2100: the audit redacts this line again (see the data-map line above).
  const full = hideDottedPasswdThrough(() => redactSecrets(`${message}${where ? ` (at ${where})` : ""}`), (text) => text.replace(/\s+/g, " "), (text) => redactSecrets(text));
  // A session TLS refusal (GitLab #2344) carries its cause as `errorCode`.
  const code = error instanceof Error ? (error.code ?? error.errorCode ?? error.name) : "Error";
  const file = typeof error?.path === "string" ? basename(error.path) : undefined;
  const token = (value) => redactSecrets(String(value)).replace(CAUSE_TOKEN, "?").slice(0, 80);
  const cause = [token(code), fn ? `in ${token(fn)}` : "", file ? `on ${token(file)}` : ""].filter(Boolean).join(" ");
  return [
    `M10 assessment failed; no clean result is inferred. Check the selected schemas and read-only metadata prerequisites. Cause: ${full}`,
    `M10-CAUSE: ${cause}`,
  ];
}

if (isCliEntryPoint(import.meta.url)) {
  if (process.argv.includes("--selftest")) selftest();
  else {
    const run = process.argv.includes("--schema") ? classifyFromSchema : inventory;
    run().catch((error) => { console.error(assessmentFailureLines(error).join("\n")); process.exitCode = 1; });
  }
}
