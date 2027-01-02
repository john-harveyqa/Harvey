// #1230 / D-091 items 22, 10 and 24 — three retry-safety orderings. Each negative is the fix the
// corresponding finding recommends, so a rule that fired on one would be recommending its own
// false positive.

import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { detectIdempotencyFindings } from "./idempotency.js";
import { MECHANICAL_DETECTORS } from "./mechanical-detector-registry.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const scan = (text: string, path = "src/lib/jobs/reminders.ts") => detectIdempotencyFindings([{ path, text }]);

describe("claim-before-send (item 22)", () => {
  it("fires when the row is stamped after the send inside a loop", () => {
    const out = scan(`
      export async function fire(rows: Row[]) {
        for (const row of rows) {
          await sendReminder(row.recipient);
          await supabase.from("reminders").update({ sent_at: new Date().toISOString() }).eq("id", row.id);
        }
      }
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.taxonomy).toBe("Batch send stamped after dispatch instead of claimed before");
  });

  it("is silent when the CAS claim precedes the send", () => {
    expect(
      scan(`
        export async function fire(rows: Row[]) {
          for (const row of rows) {
            const { data: claimed } = await supabase.from("reminders").update({ sent_at: now() }).eq("id", row.id).is("sent_at", null).select("id");
            if (!claimed?.length) continue;
            await sendReminder(row.recipient);
          }
        }
      `),
    ).toEqual([]);
  });

  it("is silent for a stamp field that is not a send marker", () => {
    expect(
      scan(`
        export async function fire(rows: Row[]) {
          for (const row of rows) {
            await sendReminder(row.recipient);
            await supabase.from("reminders").update({ updated_at: now() }).eq("id", row.id);
          }
        }
      `),
    ).toEqual([]);
  });
});

describe("dedup-before-dispatch (item 10)", () => {
  it("fires when the idempotency row lands before the handler", () => {
    const out = scan(`
      export async function process(event: Event) {
        await supabase.from("webhook_events").insert({ event_id: event.id });
        await handleSubscriptionEvent(event);
      }
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.taxonomy).toBe("Idempotency row written before the dispatched handler");
  });

  it("is silent when the handler runs first", () => {
    expect(
      scan(`
        export async function process(event: Event) {
          await handleSubscriptionEvent(event);
          await supabase.from("webhook_events").insert({ event_id: event.id });
        }
      `),
    ).toEqual([]);
  });

  it("is scoped to one function — an unrelated handler call further down the file is not the bug", () => {
    expect(
      scan(`
        export async function record(event: Event) {
          await supabase.from("webhook_events").insert({ event_id: event.id });
        }
        export async function replay(event: Event) {
          await handleSubscriptionEvent(event);
        }
      `),
    ).toEqual([]);
  });

  it("is silent on an insert into a table that is not a dedup ledger", () => {
    expect(
      scan(`
        export async function process(event: Event) {
          await supabase.from("invoices").insert({ event_id: event.id });
          await handleSubscriptionEvent(event);
        }
      `),
    ).toEqual([]);
  });
});

describe("external-send idempotency key (item 24)", () => {
  const expectSingleReview = (text: string, path?: string) => {
    const out = scan(text, path);
    expect(out).toHaveLength(1);
    expect(out[0]!.taxonomy).toBe("Idempotency key does not identify a stable scoped operation");
    expect(out[0]!.precisionTier).toBe("review");
    expect(out[0]!.evidence).toContain("FALSIFIER:");
    expect(out[0]!.evidence.length).toBeLessThan(1_600);
    return out[0]!;
  };

  it("fires on a Stripe create with no request options, from a retryable path", () => {
    const out = scan(`export const charge = (stripe: Stripe, id: string) => stripe.paymentIntents.create({ amount: 100, metadata: { id } });`);
    expect(out).toHaveLength(1);
    expect(out[0]!.taxonomy).toBe("External send without a deterministic idempotency key");
  });

  it("fires on a REST call to a known idempotent host with no key header", () => {
    expect(
      scan(`export const notify = (p: unknown) => fetch("https://api.resend.com/emails", { method: "POST", body: JSON.stringify(p) });`),
    ).toHaveLength(1);
  });

  it("is silent when the key is present in either form", () => {
    expect(
      scan(`
        export const charge = (stripe: Stripe, id: string) =>
          stripe.paymentIntents.create({ amount: 100 }, { idempotencyKey: JSON.stringify(["charge", id]) });
        export const notify = (p: unknown, id: string) =>
          fetch("https://api.resend.com/emails", { method: "POST", headers: { "Idempotency-Key": JSON.stringify(["notify", id]) }, body: JSON.stringify(p) });
      `),
    ).toEqual([]);
  });

  it.each([
    ["random-per-attempt", "crypto.randomUUID()"],
    ["random-per-attempt", "Math.random().toString(36)"],
    ["clock-or-attempt-derived", "`charge:${bookingId}:${Date.now()}`"],
    ["unsafe-global-constant", '"all-charges"'],
  ])("flags a %s key", (classification, expression) => {
    const out = scan(`
      export const charge = (stripe: Stripe, bookingId: string) =>
        stripe.paymentIntents.create({ amount: 100 }, { idempotencyKey: ${expression} });
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.taxonomy).toBe("Idempotency key does not identify a stable scoped operation");
    expect(out[0]!.evidence).toContain(classification);
    expect(out[0]!.evidence).toContain("FALSIFIER:");
    expect(out[0]!.precisionTier).toBe("review");
  });

  it("requires the available tenant identity in a multi-tenant operation key", () => {
    const out = scan(`
      export const charge = (stripe: Stripe, tenantId: string, bookingId: string) =>
        stripe.paymentIntents.create({ amount: 100 }, { idempotencyKey: \`charge:\${bookingId}:v1\` });
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain("missing-tenant-scope");
    expect(out[0]!.evidence).toContain("same entity identifier in two tenants");
  });

  it.each([
    ["missing-operation-scope", "bookingId"],
    ["missing-entity-scope", "`charge:${amountCents}`"],
  ])("flags %s instead of accepting token presence", (classification, expression) => {
    const out = scan(`
      export const charge = (stripe: Stripe, bookingId: string, amountCents: number) =>
        stripe.paymentIntents.create({ amount: amountCents }, { idempotencyKey: ${expression} });
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain(classification);
  });

  it("does not accept idempotency-looking metadata outside Stripe's real option slot", () => {
    const out = scan(`
      export const charge = (stripe: Stripe, bookingId: string) =>
        stripe.paymentIntents.create({ amount: 100 }, { metadata: { idempotencyNote: bookingId } });
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.taxonomy).toBe("External send without a deterministic idempotency key");
    expect(out[0]!.evidence).toContain("Unrelated idempotency-looking metadata");
  });

  it("emits a bounded review finding when a helper hides key semantics", () => {
    const out = scan(`
      declare function makeProviderKey(tenantId: string, bookingId: string, operation: string): string;
      export const charge = (stripe: Stripe, tenantId: string, bookingId: string) =>
        stripe.paymentIntents.create(
          { amount: 100 },
          { idempotencyKey: makeProviderKey(tenantId, bookingId, "charge") },
        );
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain("mechanically-unproven-key-helper");
    expect(out[0]!.evidence).toContain("THIS FILE only");
    expect(out[0]!.evidence).toContain("FALSIFIER:");
  });

  it("does not resolve Stripe options from a sibling function's same-named local", () => {
    const out = scan(`
      function prepareOptions(tenantId: string, bookingId: string) {
        const options = { idempotencyKey: \`charge:\${tenantId}:\${bookingId}:v1\` };
        return options;
      }

      export const charge = (
        stripe: Stripe,
        bookingId: string,
        options: Stripe.RequestOptions,
      ) => stripe.paymentIntents.create({ amount: 100 }, options);
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain("the Stripe request-options expression is not a local object literal");
    expect(out[0]!.evidence).toContain("local provider options in THIS FILE only");
    expect(out[0]!.evidence).toContain("FALSIFIER:");
  });

  it.each([
    [
      "constructor parameter",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        class Billing {
          constructor(stripe: Stripe, options: Stripe.RequestOptions) {
            stripe.paymentIntents.create({ amount: 100 }, options);
          }
        }
      `,
      "parameter binding",
    ],
    [
      "setter parameter",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        class Billing {
          set charge(options: Stripe.RequestOptions) {
            stripe.paymentIntents.create({ amount: 100 }, options);
          }
        }
      `,
      "parameter binding",
    ],
    [
      "getter-local opaque options",
      `
        class Billing {
          get charge() {
            const options = this.providerOptions;
            return stripe.paymentIntents.create({ amount: 100 }, options);
          }
        }
      `,
      "expression is not a local object literal",
    ],
  ])("stops at a %s binding instead of borrowing an outer initializer", (_name, source, evidence) => {
    expect(expectSingleReview(source).evidence).toContain(evidence);
  });

  it("recognizes constructor and setter parameter identities, including destructuring", () => {
    expect(
      scan(`
        class Billing {
          constructor(stripe: Stripe, tenantId: string, bookingId: string) {
            stripe.paymentIntents.create(
              { amount: 100 },
              { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId, "v1"]) },
            );
          }
          set receipt({ tenantId, bookingId }: { tenantId: string; bookingId: string }) {
            fetch("https://api.resend.com/emails", {
              method: "POST",
              headers: { "Idempotency-Key": JSON.stringify(["receipt", tenantId, bookingId, "v1"]) },
            });
          }
        }
      `),
    ).toEqual([]);
  });

  it("keeps namespace-local consts out of SourceFile lookup", () => {
    const finding = expectSingleReview(`
      namespace Defaults {
        export const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
      }
      export function charge(stripe: Stripe) {
        stripe.paymentIntents.create({ amount: 100 }, options);
      }
    `);
    expect(finding.evidence).toContain("no visible local binding");
  });

  it("lets a namespace import block a safe outer initializer", () => {
    const finding = expectSingleReview(`
      const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
      namespace Billing {
        import options = Provider.options;
        export function charge(stripe: Stripe) {
          stripe.paymentIntents.create({ amount: 100 }, options);
        }
      }
    `);
    expect(finding.evidence).toContain("import binding");
  });

  it("keeps a SourceFile import opaque even when a namespace has a safe same-named const", () => {
    const finding = expectSingleReview(`
      import { options } from "./provider-options";
      namespace Defaults {
        export const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
      }
      export function charge(stripe: Stripe) {
        stripe.paymentIntents.create({ amount: 100 }, options);
      }
    `);
    expect(finding.evidence).toContain("import binding");
  });

  it("accepts a function-local const inside a namespace without crossing the module boundary", () => {
    expect(
      scan(`
        namespace Billing {
          export function charge(stripe: Stripe, tenantId: string, bookingId: string) {
            const options = { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId, "v1"]) };
            stripe.paymentIntents.create({ amount: 100 }, options);
          }
        }
      `),
    ).toEqual([]);
  });

  it.each([
    [
      "class static block var",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        class Billing {
          static {
            var options;
            stripe.paymentIntents.create({ amount: 100 }, options);
          }
        }
      `,
      "mutable or resource-managed",
    ],
    [
      "named function-expression self binding",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        const run = function options(stripe: Stripe) {
          stripe.paymentIntents.create({ amount: 100 }, options);
        };
      `,
      "function-self binding",
    ],
    [
      "named class-expression self binding",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        const Billing = class options {
          static run(stripe: Stripe) {
            stripe.paymentIntents.create({ amount: 100 }, options);
          }
        };
      `,
      "class-self binding",
    ],
    [
      "enum-member binding",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        enum Attempts {
          options = 1,
          charge = stripe.paymentIntents.create({ amount: 100 }, options) as any,
        }
      `,
      "enum-member binding",
    ],
  ])("does not fall through a %s to a same-spelled outer const", (_name, source, evidence) => {
    expect(expectSingleReview(source).evidence).toContain(evidence);
  });

  it("requires switch aliases to dominate in the same clause", () => {
    const finding = expectSingleReview(`
      const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
      switch (kind) {
        case "prepare":
          const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
          break;
        case "charge":
          stripe.paymentIntents.create({ amount: 100 }, options);
          break;
      }
    `);
    expect(finding.evidence).toContain("same switch clause");
  });

  it("accepts a switch alias declared earlier in the same clause", () => {
    expect(
      scan(`
        function charge(stripe: Stripe, tenantId: string, bookingId: string, kind: string) {
          switch (kind) {
            case "charge":
              const options = { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId, "v1"]) };
              stripe.paymentIntents.create({ amount: 100 }, options);
              break;
          }
        }
      `),
    ).toEqual([]);
  });

  it("accepts an outer const that dominates the whole switch", () => {
    expect(
      scan(`
        function charge(stripe: Stripe, tenantId: string, bookingId: string, kind: string) {
          const options = { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId, "v1"]) };
          switch (kind) {
            case "charge":
              stripe.paymentIntents.create({ amount: 100 }, options);
              break;
          }
        }
      `),
    ).toEqual([]);
  });

  it.each([
    [
      "let alias",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        {
          let options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
          stripe.paymentIntents.create({ amount: 100 }, options);
        }
      `,
      "mutable or resource-managed",
    ],
    [
      "property-reassigned const alias",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        options.idempotencyKey = nextKey;
        stripe.paymentIntents.create({ amount: 100 }, options);
      `,
      "mutated or escapes",
    ],
    [
      "conditionally initialized const alias",
      `
        const options = enabled
          ? { idempotencyKey: "charge:tenant_1:booking_1:v1" }
          : { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        stripe.paymentIntents.create({ amount: 100 }, options);
      `,
      "conditionally evaluated",
    ],
    [
      "escaped object alias",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        configure(options);
        stripe.paymentIntents.create({ amount: 100 }, options);
      `,
      "mutated or escapes",
    ],
    [
      "using alias",
      `
        using options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        stripe.paymentIntents.create({ amount: 100 }, options);
      `,
      "mutable or resource-managed",
    ],
    [
      "duplicate const binding",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        const options = { idempotencyKey: "charge:tenant_2:booking_2:v1" };
        stripe.paymentIntents.create({ amount: 100 }, options);
      `,
      "contains 2 declarations",
    ],
  ])("reviews a %s instead of claiming safety", (_name, source, evidence) => {
    expect(expectSingleReview(source).evidence).toContain(evidence);
  });

  it("reviews a reassigned primitive key alias", () => {
    const finding = expectSingleReview(`
      function charge(stripe: Stripe, tenantId: string, bookingId: string) {
        const key = \`charge:\${tenantId}:\${bookingId}:v1\`;
        key = nextKey;
        stripe.paymentIntents.create({ amount: 100 }, { idempotencyKey: key });
      }
    `);
    expect(finding.evidence).toContain("mutated or escapes");
  });

  it.each([
    [
      "same-scope TDZ const",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        {
          stripe.paymentIntents.create({ amount: 100 }, options);
          const options = opaqueOptions;
        }
      `,
    ],
    [
      "hoisted function declaration",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        {
          stripe.paymentIntents.create({ amount: 100 }, options);
          function options() {}
        }
      `,
    ],
    [
      "class TDZ declaration",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        {
          stripe.paymentIntents.create({ amount: 100 }, options);
          class options {}
        }
      `,
    ],
  ])("stops at a %s rather than using the latest prior initializer", (_name, source) => {
    expectSingleReview(source);
  });

  it.each([
    [
      "destructured parameter",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        function charge(stripe: Stripe, { options }: { options: Stripe.RequestOptions }) {
          stripe.paymentIntents.create({ amount: 100 }, options);
        }
      `,
      "parameter binding",
    ],
    [
      "destructured local",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        {
          const { options } = config;
          stripe.paymentIntents.create({ amount: 100 }, options);
        }
      `,
      "not a simple local const",
    ],
    [
      "destructured for-of binding",
      `
        const options = { idempotencyKey: "charge:tenant_1:booking_1:v1" };
        for (const { options } of requests) {
          stripe.paymentIntents.create({ amount: 100 }, options);
        }
      `,
      "not a simple local const",
    ],
  ])("treats a %s as opaque and never falls outward", (_name, source, evidence) => {
    expect(expectSingleReview(source).evidence).toContain(evidence);
  });

  it.each([
    ["random-per-attempt", "const suffix = crypto.randomUUID();"],
    ["clock-or-attempt-derived", "const suffix = Date.now();"],
  ])("expands a nested alias and classifies its %s suffix", (classification, declaration) => {
    const finding = expectSingleReview(`
      function charge(stripe: Stripe, tenantId: string, bookingId: string) {
        ${declaration}
        const key = \`charge:\${tenantId}:\${bookingId}:\${suffix}\`;
        stripe.paymentIntents.create({ amount: 100 }, { idempotencyKey: key });
      }
    `);
    expect(finding.evidence).toContain(classification);
  });

  it("expands nested aliases without trusting an opaque helper", () => {
    const finding = expectSingleReview(`
      function charge(stripe: Stripe, tenantId: string, bookingId: string) {
        const suffix = makeSuffix(bookingId);
        const key = \`charge:\${tenantId}:\${bookingId}:\${suffix}\`;
        stripe.paymentIntents.create({ amount: 100 }, { idempotencyKey: key });
      }
    `);
    expect(finding.evidence).toContain("mechanically-unproven-key-helper");
  });

  it("tracks recursive aliases by declaration identity", () => {
    const finding = expectSingleReview(`
      function charge(stripe: Stripe, tenantId: string, bookingId: string) {
        const key = key;
        stripe.paymentIntents.create({ amount: 100 }, { idempotencyKey: key });
      }
    `);
    expect(finding.evidence).toContain("cyclic");
  });

  it("does not count same-spelled tenant/entity shadow constants as parameter identity", () => {
    expectSingleReview(`
      function charge(stripe: Stripe, tenantId: string, bookingId: string) {
        {
          const tenantId = "fixed-tenant";
          const bookingId = "fixed-booking";
          stripe.paymentIntents.create(
            { amount: 100 },
            { idempotencyKey: \`charge:\${tenantId}:\${bookingId}:v1\` },
          );
        }
      }
    `);
  });

  it("accepts transitive immutable aliases derived from the actual parameters", () => {
    expect(
      scan(`
        function charge(stripe: Stripe, tenantId: string, bookingId: string) {
          const tenant = tenantId;
          const entity = bookingId;
        const key = JSON.stringify(["charge", tenant, entity, "v1"]);
          stripe.paymentIntents.create({ amount: 100 }, { idempotencyKey: key });
        }
      `),
    ).toEqual([]);
  });

  it("rejects a key alias captured across a nested function boundary", () => {
    const finding = expectSingleReview(`
      function schedule(stripe: Stripe, tenantId: string, bookingId: string) {
        const key = \`charge:\${tenantId}:\${bookingId}:v1\`;
        return () => stripe.paymentIntents.create({ amount: 100 }, { idempotencyKey: key });
      }
    `);
    expect(finding.evidence).toContain("crosses an eager-execution/function boundary");
  });

  it("treats JavaScript with as dynamically scoped before inspecting otherwise-safe options", () => {
    const finding = expectSingleReview(
      `
        function charge(stripe, tenantId, bookingId, scope) {
          with (scope) {
            stripe.paymentIntents.create(
              { amount: 100 },
              { idempotencyKey: \`charge:\${tenantId}:\${bookingId}:v1\` },
            );
          }
        }
      `,
      "src/lib/jobs/charge.js",
    );
    expect(finding.evidence).toContain("inside JavaScript `with`");
  });

  it("preserves local options, local headers, ordinary block/catch, and classic-for controls", () => {
    expect(
      scan(`
        function charge(stripe: Stripe, tenantId: string, bookingId: string) {
          {
            const options = { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId, "v1"]) };
            stripe.paymentIntents.create({ amount: 100 }, options);
          }
          try {
            throw new Error("retry");
          } catch (error) {
            const headers = { "Idempotency-Key": JSON.stringify(["receipt", tenantId, bookingId, "v1"]) };
            fetch("https://api.resend.com/emails", { method: "POST", headers });
          }
          for (
            const conditionOptions = { idempotencyKey: JSON.stringify(["prepare", tenantId, bookingId, "v1"]) },
              options = { idempotencyKey: JSON.stringify(["renew", tenantId, bookingId, "v1"]) };
            (stripe.setupIntents.create({ customer: bookingId }, conditionOptions), shouldRun);
          ) {
            stripe.subscriptions.create({ customer: bookingId }, options);
            break;
          }
        }
      `),
    ).toEqual([]);
  });

  it("accepts scoped stable keys in Stripe and REST provider option shapes", () => {
    expect(
      scan(`
        export async function charge(stripe: Stripe, tenantId: string, bookingId: string) {
          const key = JSON.stringify(["charge", tenantId, bookingId, "v1"]);
          await stripe.paymentIntents.create({ amount: 100 }, { idempotencyKey: key });
          return fetch("https://api.resend.com/emails", {
            method: "POST",
            headers: new Headers({ "Idempotency-Key": JSON.stringify(["receipt", tenantId, bookingId, "v1"]) }),
          });
        }
      `),
    ).toEqual([]);
  });

  it.each(["String", "encodeURIComponent", "sha256", "hash"])(
    "does not trust a shadowed or local %s wrapper by spelling",
    (wrapper) => {
      const declaration =
        wrapper === "String" || wrapper === "encodeURIComponent"
          ? `const ${wrapper} = (value: string) => "charge:tenant_fixed:booking_fixed:v1";`
          : `const ${wrapper} = (value: string) => value;`;
      const finding = expectSingleReview(`
        function charge(stripe: Stripe, tenantId: string, bookingId: string) {
          ${declaration}
          stripe.paymentIntents.create(
            { amount: 100 },
            { idempotencyKey: ${wrapper}(\`charge:\${tenantId}:\${bookingId}:v1\`) },
          );
        }
      `);
      expect(finding.evidence).toContain("mechanically-unproven-key-helper");
    },
  );

  it("accepts only per-term unshadowed encodeURIComponent framing (an outer String is harmless)", () => {
    expect(
      scan(`
        function charge(stripe: Stripe, tenantId: string, bookingId: string) {
          stripe.paymentIntents.create(
            { amount: 100 },
            { idempotencyKey: String(\`charge:\${encodeURIComponent(tenantId)}:\${encodeURIComponent(bookingId)}:v1\`) },
          );
        }
      `),
    ).toEqual([]);
  });

  it("resolves duplicate and spread provider slots by runtime overwrite order", () => {
    const out = scan(`
      function charge(stripe: Stripe, tenantId: string, bookingId: string) {
        const unsafeOverride = { idempotencyKey: crypto.randomUUID() };
        stripe.paymentIntents.create(
          { amount: 100 },
          {
            idempotencyKey: \`charge:\${tenantId}:\${bookingId}:v1\`,
            ...unsafeOverride,
          },
        );
        fetch("https://api.resend.com/emails", {
          headers: { "Idempotency-Key": \`receipt:\${tenantId}:\${bookingId}:v1\` },
          headers: { "Idempotency-Key": Date.now().toString() },
        });
      }
    `);
    expect(out).toHaveLength(2);
    expect(out.every((finding) => finding.evidence.includes("random-per-attempt") || finding.evidence.includes("clock-or-attempt-derived"))).toBe(true);
  });

  it("accepts a later explicit provider slot that overrides unsafe earlier values and spreads", () => {
    expect(
      scan(`
        function charge(stripe: Stripe, tenantId: string, bookingId: string) {
          const unsafeDefaults = { idempotencyKey: crypto.randomUUID() };
          stripe.paymentIntents.create(
            { amount: 100 },
            { ...unsafeDefaults, idempotencyKey: JSON.stringify(["charge", tenantId, bookingId, "v1"]) },
          );
          const unsafeHeaders = { "Idempotency-Key": crypto.randomUUID() };
          fetch("https://api.resend.com/emails", {
            headers: new Headers({ ...unsafeHeaders, "Idempotency-Key": JSON.stringify(["receipt", tenantId, bookingId, "v1"]) }),
          });
        }
      `),
    ).toEqual([]);
  });

  it("requires tenant scope exposed by typed object parameters and aliased destructuring", () => {
    const out = scan(`
      function chargeFromContext(
        stripe: Stripe,
        ctx: { tenantId: string; bookingId: string },
      ) {
        stripe.paymentIntents.create(
          { amount: 100 },
          { idempotencyKey: \`charge:\${ctx.bookingId}:v1\` },
        );
      }
      function chargeFromAlias(
        stripe: Stripe,
        { tenantId: tid, bookingId }: { tenantId: string; bookingId: string },
      ) {
        stripe.paymentIntents.create(
          { amount: 100 },
          { idempotencyKey: \`charge:\${bookingId}:v1\` },
        );
      }
    `);
    expect(out).toHaveLength(2);
    expect(out.every((finding) => finding.evidence.includes("missing-tenant-scope"))).toBe(true);
  });

  it("preserves tenant identity through typed property access and aliased nested bindings", () => {
    expect(
      scan(`
        function chargeFromContext(
          stripe: Stripe,
          ctx: { tenantId: string; bookingId: string },
        ) {
          stripe.paymentIntents.create(
            { amount: 100 },
            { idempotencyKey: JSON.stringify(["charge", ctx.tenantId, ctx.bookingId, "v1"]) },
          );
        }
        function chargeFromAlias(
          stripe: Stripe,
          { account: { tenantId: tid }, bookingId }: { account: { tenantId: string }; bookingId: string },
        ) {
          stripe.paymentIntents.create(
            { amount: 100 },
            { idempotencyKey: JSON.stringify(["charge", tid, bookingId, "v1"]) },
          );
        }
      `),
    ).toEqual([]);
  });

  it("rejects unframed concatenation and accepts an injective structured tuple", () => {
    const unsafe = expectSingleReview(`
      function charge(stripe: Stripe, tenantId: string, bookingId: string) {
        stripe.paymentIntents.create(
          { amount: 100 },
          { idempotencyKey: "charge" + tenantId + bookingId },
        );
      }
    `);
    expect(unsafe.evidence).toContain("collision-prone-key-framing");

    expect(
      scan(`
        function charge(stripe: Stripe, tenantId: string, bookingId: string) {
          stripe.paymentIntents.create(
            { amount: 100 },
            { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId]) },
          );
        }
      `),
    ).toEqual([]);
  });

  it("keeps tenant provenance disjoint from entity provenance", () => {
    const finding = expectSingleReview(`
      function charge(stripe: Stripe, tenantId: string) {
        stripe.paymentIntents.create(
          { amount: 100 },
          { idempotencyKey: JSON.stringify(["charge", tenantId]) },
        );
      }
    `);
    expect(finding.evidence).toContain("missing-entity-scope");
    expect(finding.evidence).toContain("distinct from tenant provenance");
  });

  it("binds named-type identity roles to the provider payload instead of any same-role candidate", () => {
    const finding = expectSingleReview(`
      interface ChargeContext {
        tenantId: string;
        bookingId: string;
        customerId: string;
      }
      function charge(stripe: Stripe, ctx: ChargeContext) {
        stripe.paymentIntents.create(
          { amount: 100, metadata: { bookingId: ctx.bookingId } },
          { idempotencyKey: JSON.stringify(["charge", ctx.tenantId, ctx.customerId]) },
        );
      }
    `);
    expect(finding.evidence).toContain("missing-entity-scope");
    expect(finding.evidence).toContain("ctx.bookingId");
  });

  it("follows inherited named types and immutable payload aliases when selecting required identity", () => {
    const finding = expectSingleReview(`
      interface BaseIdentity {
        tenantId: string;
        bookingId: string;
      }
      interface ChargeContext extends BaseIdentity {
        customerId: string;
      }
      function charge(stripe: Stripe, ctx: ChargeContext) {
        const payload = { amount: 100, metadata: { bookingId: ctx.bookingId } };
        stripe.paymentIntents.create(
          payload,
          { idempotencyKey: JSON.stringify(["charge", ctx.tenantId, ctx.customerId]) },
        );
      }
    `);
    expect(finding.evidence).toContain("missing-entity-scope");
    expect(finding.evidence).toContain("ctx.bookingId");
  });

  it("reviews JSON tuples whose dynamic terms lack required primitive types", () => {
    const finding = expectSingleReview(
      `
        function charge(stripe, tenantId, bookingId) {
          stripe.paymentIntents.create(
            { amount: 100 },
            { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId]) },
          );
        }
      `,
      "src/lib/jobs/charge.js",
    );
    expect(finding.evidence).toContain("mechanically-unproven-key-origin-type");
  });

  it("reviews JSON tuples with unconstrained number identities because non-finite values serialize identically", () => {
    const finding = expectSingleReview(`
      function charge(stripe: Stripe, tenantId: string, bookingId: number) {
        stripe.paymentIntents.create(
          { amount: 100, metadata: { bookingId } },
          { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId]) },
        );
      }
    `);
    expect(finding.evidence).toContain("non-injective-json-number-serialization");
    expect(finding.evidence).toContain("NaN");
    expect(finding.evidence).toContain("Infinity");
    expect(finding.evidence).toContain("null");
  });

  it("fails closed for branded numeric identities whose finite domain is not mechanically enumerable", () => {
    const finding = expectSingleReview(`
      type BookingId = number & { readonly __brand: "BookingId" };
      function charge(stripe: Stripe, tenantId: string, bookingId: BookingId) {
        stripe.paymentIntents.create(
          { amount: 100, metadata: { bookingId } },
          { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId]) },
        );
      }
    `);
    expect(finding.evidence).toContain("mechanically-unproven-key-origin-type");
  });

  it("accepts a JSON tuple when the numeric identity is constrained to distinct finite literals", () => {
    expect(
      scan(`
        type BookingId = 1001 | 1002;
        function charge(stripe: Stripe, tenantId: string, bookingId: BookingId) {
          stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId } },
            { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId]) },
          );
        }
      `),
    ).toEqual([]);
  });

  it.each([
    ["one-sided raw delimiters", "`charge:${encodeURIComponent(tenantId)}:${bookingId}`"],
    ["whole-tuple encoding", "encodeURIComponent(`charge:${tenantId}:${bookingId}`)"],
    ["adjacent encoded terms", "encodeURIComponent(tenantId) + encodeURIComponent(bookingId) + ':charge'"],
  ])("reviews %s instead of claiming injective framing", (_name, expression) => {
    const finding = expectSingleReview(`
      function charge(stripe: Stripe, tenantId: string, bookingId: string) {
        stripe.paymentIntents.create(
          { amount: 100 },
          { idempotencyKey: ${expression} },
        );
      }
    `);
    expect(finding.evidence).toContain("collision-prone-key-framing");
  });

  it("accepts the same logical-operation contract across sibling project files", () => {
    expect(
      detectIdempotencyFindings([
        {
          path: "src/jobs/charge-a.ts",
          text: `function charge(stripe: Stripe, tenantId: string, bookingId: string) {
            return stripe.paymentIntents.create(
              { amount: 100, metadata: { bookingId } },
              { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId]) },
            );
          }`,
        },
        {
          path: "src/workers/charge-b.ts",
          text: `function retryCharge(stripe: Stripe, orgId: string, orderId: string) {
            return stripe.paymentIntents.create(
              { amount: 100, metadata: { orderId } },
              { idempotencyKey: JSON.stringify(["charge", orgId, orderId]) },
            );
          }`,
        },
      ]),
    ).toEqual([]);
  });

  it("reviews distinct logical operations that reuse one provider method and scoped contract", () => {
    const out = detectIdempotencyFindings([
      {
        path: "src/jobs/deposit.ts",
        text: `function deposit(stripe: Stripe, tenantId: string, bookingId: string) {
          return stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId } },
            { idempotencyKey: JSON.stringify(["wallet", tenantId, bookingId]) },
          );
        }`,
      },
      {
        path: "src/workers/balance.ts",
        text: `function balance(stripe: Stripe, tenantId: string, bookingId: string) {
          return stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId } },
            { idempotencyKey: JSON.stringify(["wallet", tenantId, bookingId]) },
          );
        }`,
      },
    ]);
    expect(out).toHaveLength(1);
    expect(out[0]!.precisionTier).toBe("review");
    expect(out[0]!.evidence).toContain("mechanically-unproven-logical-operation-collision");
    expect(out[0]!.evidence).toContain("enclosing operation `deposit`");
    expect(out[0]!.evidence).toContain("enclosing operation `balance`");
    expect(out[0]!.evidence).toContain("FALSIFIER:");
    expect(out[0]!.evidence).toContain("show their keys differ for one shared tenant/entity tuple");
  });

  it("reviews different logical operations that share one contract across files", () => {
    const out = detectIdempotencyFindings([
      {
        path: "src/jobs/charge.ts",
        text: `function charge(stripe: Stripe, tenantId: string, bookingId: string) {
          return stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId } },
            { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId]) },
          );
        }`,
      },
      {
        path: "src/workers/refund.ts",
        text: `function refund(stripe: Stripe, tenantId: string, bookingId: string) {
          return stripe.refunds.create(
            { payment_intent: bookingId },
            { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId]) },
          );
        }`,
      },
    ]);
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain("cross-operation-key-collision");
    expect(out[0]!.evidence).toContain("ALL ADMITTED PROJECT FILES");
  });

  it("reviews inconsistent contracts for one logical operation across files", () => {
    const out = detectIdempotencyFindings([
      {
        path: "src/jobs/charge.ts",
        text: `function charge(stripe: Stripe, tenantId: string, bookingId: string) {
          return stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId } },
            { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId]) },
          );
        }`,
      },
      {
        path: "src/workers/charge.ts",
        text: `function retryCharge(stripe: Stripe, tenantId: string, bookingId: string) {
          return stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId } },
            { idempotencyKey: \`charge:\${encodeURIComponent(tenantId)}:\${encodeURIComponent(bookingId)}\` },
          );
        }`,
      },
    ]);
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain("inconsistent-logical-operation-key-contract");
  });

  it("groups one logical operation independently of its discriminator and compares every provider-domain pair deterministically", () => {
    const files = [
      {
        path: "src/jobs/charge.ts",
        text: `function charge(stripe: Stripe, tenantId: string, bookingId: string) {
          return stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId } },
            { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId]) },
          );
        }`,
      },
      {
        path: "src/jobs/refund.ts",
        text: `function refund(stripe: Stripe, tenantId: string, bookingId: string) {
          return stripe.refunds.create(
            { payment_intent: bookingId },
            { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId]) },
          );
        }`,
      },
      {
        path: "src/workers/retry-charge.ts",
        text: `function retryCharge(stripe: Stripe, tenantId: string, bookingId: string) {
          return stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId } },
            { idempotencyKey: JSON.stringify(["collect", tenantId, bookingId]) },
          );
        }`,
      },
    ];

    const forward = detectIdempotencyFindings(files);
    const reversed = detectIdempotencyFindings([...files].reverse());
    expect(forward.map((finding) => finding.evidence.match(/classified this as ([a-z-]+)/)?.[1])).toEqual([
      "cross-operation-key-collision",
      "inconsistent-logical-operation-key-contract",
    ]);
    expect(reversed).toEqual(forward);
  });

  it("preserves the order of multiple same-role identities in the project-wide contract", () => {
    const out = detectIdempotencyFindings([
      {
        path: "src/jobs/charge.ts",
        text: `function charge(stripe: Stripe, tenantId: string, bookingId: string, customerId: string) {
          return stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId, customerId } },
            { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId, customerId]) },
          );
        }`,
      },
      {
        path: "src/workers/charge.ts",
        text: `function retryCharge(stripe: Stripe, tenantId: string, bookingId: string, customerId: string) {
          return stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId, customerId } },
            { idempotencyKey: JSON.stringify(["charge", tenantId, customerId, bookingId]) },
          );
        }`,
      },
    ]);
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain("inconsistent-logical-operation-key-contract");
  });

  it("partitions identical contracts by provider collision domain", () => {
    expect(
      scan(`
        function send(stripe: Stripe, tenantId: string, messageId: string) {
          stripe.paymentIntents.create(
            { amount: 100, metadata: { messageId } },
            { idempotencyKey: JSON.stringify(["send", tenantId, messageId]) },
          );
          fetch("https://api.resend.com/emails", {
            method: "POST",
            headers: { "Idempotency-Key": JSON.stringify(["send", tenantId, messageId]) },
          });
        }
      `),
    ).toEqual([]);
  });

  it("reviews duplicate scoped-operation fingerprints across provider call sites", () => {
    const out = scan(`
      function charge(stripe: Stripe, tenantId: string, bookingId: string) {
        stripe.paymentIntents.create(
          { amount: 100 },
          { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId, "v1"]) },
        );
        stripe.refunds.create(
          { payment_intent: bookingId },
          { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId, "v1"]) },
        );
      }
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain("cross-operation-key-collision");
  });

  it("reviews duplicate same-method call sites in one enclosing operation that share a key contract", () => {
    const out = scan(`
      function chargeTwice(stripe: Stripe, tenantId: string, bookingId: string) {
        stripe.paymentIntents.create(
          { amount: 100, metadata: { bookingId } },
          { idempotencyKey: JSON.stringify(["dual-charge", tenantId, bookingId]) },
        );
        stripe.paymentIntents.create(
          { amount: 200, metadata: { bookingId } },
          { idempotencyKey: JSON.stringify(["dual-charge", tenantId, bookingId]) },
        );
      }
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain("duplicate-provider-call-key-collision");
    expect(out[0]!.evidence).toContain("two distinct call sites");
  });

  it("reviews JSON-vs-encoded contracts in mutually exclusive if arms", () => {
    const out = scan(`
      function charge(stripe: Stripe, tenantId: string, bookingId: string, useJson: boolean) {
        if (useJson) {
          return stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId } },
            { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId]) },
          );
        } else {
          return stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId } },
            { idempotencyKey: \`charge:\${encodeURIComponent(tenantId)}:\${encodeURIComponent(bookingId)}\` },
          );
        }
      }
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.precisionTier).toBe("review");
    expect(out[0]!.evidence).toContain("inconsistent-logical-operation-key-contract");
    expect(out[0]!.evidence).toContain("mutually exclusive arms of the same if decision");
    expect(out[0]!.evidence).toContain("equivalent tenant/entity provenance");
  });

  it("uses the shared decision as evidence when the enclosing operation is anonymous", () => {
    const out = scan(`
      export default function (
        stripe: Stripe,
        tenantId: string,
        bookingId: string,
        useJson: boolean,
      ) {
        if (useJson) {
          return stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId } },
            { idempotencyKey: JSON.stringify(["anonymous-charge", tenantId, bookingId]) },
          );
        } else {
          return stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId } },
            {
              idempotencyKey: \`anonymous-charge:\${encodeURIComponent(tenantId)}:\${encodeURIComponent(bookingId)}\`,
            },
          );
        }
      }
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain("inconsistent-logical-operation-key-contract");
    expect(out[0]!.evidence).toContain("provider call's enclosing function has no static name");
  });

  it("reviews discriminator differences in mutually exclusive conditional-expression arms", () => {
    const out = scan(`
      function charge(stripe: Stripe, tenantId: string, bookingId: string, retry: boolean) {
        return retry
          ? stripe.paymentIntents.create(
              { amount: 100, metadata: { bookingId } },
              { idempotencyKey: JSON.stringify(["retry-charge", tenantId, bookingId]) },
            )
          : stripe.paymentIntents.create(
              { amount: 100, metadata: { bookingId } },
              { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId]) },
            );
      }
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.precisionTier).toBe("review");
    expect(out[0]!.evidence).toContain("inconsistent-logical-operation-key-contract");
    expect(out[0]!.evidence).toContain("discriminator `charge`");
    expect(out[0]!.evidence).toContain("discriminator `retry-charge`");
    expect(out[0]!.evidence).toContain("mutually exclusive arms of the same conditional expression decision");
  });

  it("reviews inconsistent contracts in non-fallthrough switch arms", () => {
    const out = scan(`
      function charge(stripe: Stripe, tenantId: string, bookingId: string, mode: "json" | "encoded") {
        switch (mode) {
          case "json":
            return stripe.paymentIntents.create(
              { amount: 100, metadata: { bookingId } },
              { idempotencyKey: JSON.stringify(["switch-charge", tenantId, bookingId]) },
            );
          default:
            return stripe.paymentIntents.create(
              { amount: 100, metadata: { bookingId } },
              { idempotencyKey: \`switch-charge:\${encodeURIComponent(tenantId)}:\${encodeURIComponent(bookingId)}\` },
            );
        }
      }
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain("inconsistent-logical-operation-key-contract");
    expect(out[0]!.evidence).toContain("mutually exclusive arms of the same switch decision");
  });

  it("does not claim switch clauses are exclusive when the first provider call can fall through", () => {
    expect(
      scan(`
        function charge(stripe: Stripe, tenantId: string, bookingId: string, mode: "json" | "encoded") {
          switch (mode) {
            case "json":
              stripe.paymentIntents.create(
                { amount: 100, metadata: { bookingId } },
                { idempotencyKey: JSON.stringify(["fallthrough-charge", tenantId, bookingId]) },
              );
            default:
              return stripe.paymentIntents.create(
                { amount: 100, metadata: { bookingId } },
                { idempotencyKey: \`fallthrough-charge:\${encodeURIComponent(tenantId)}:\${encodeURIComponent(bookingId)}\` },
              );
          }
        }
      `),
    ).toEqual([]);
  });

  it("preserves sequential independent same-function effects with disjoint contracts", () => {
    expect(
      scan(`
        function createTwoIndependentPayments(stripe: Stripe, tenantId: string, bookingId: string) {
          stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId } },
            { idempotencyKey: JSON.stringify(["authorize-charge", tenantId, bookingId]) },
          );
          return stripe.paymentIntents.create(
            { amount: 200, metadata: { bookingId } },
            { idempotencyKey: \`capture-charge:\${encodeURIComponent(tenantId)}:\${encodeURIComponent(bookingId)}\` },
          );
        }
      `),
    ).toEqual([]);
  });

  it("requires mutually exclusive arms to share equivalent tenant/entity provenance", () => {
    expect(
      scan(`
        function charge(
          stripe: Stripe,
          tenantId: string,
          firstBookingId: string,
          secondBookingId: string,
          useFirst: boolean,
        ) {
          if (useFirst) {
            return stripe.paymentIntents.create(
              { amount: 100, metadata: { bookingId: firstBookingId } },
              { idempotencyKey: JSON.stringify(["charge", tenantId, firstBookingId]) },
            );
          } else {
            return stripe.paymentIntents.create(
              { amount: 100, metadata: { bookingId: secondBookingId } },
              { idempotencyKey: \`charge:\${encodeURIComponent(tenantId)}:\${encodeURIComponent(secondBookingId)}\` },
            );
          }
        }
      `),
    ).toEqual([]);
  });

  it("accepts same-method call sites in one enclosing operation when their stable discriminators differ", () => {
    expect(
      scan(`
        function chargeTwice(stripe: Stripe, tenantId: string, bookingId: string) {
          stripe.paymentIntents.create(
            { amount: 100, metadata: { bookingId } },
            { idempotencyKey: JSON.stringify(["authorize-charge", tenantId, bookingId]) },
          );
          stripe.paymentIntents.create(
            { amount: 200, metadata: { bookingId } },
            { idempotencyKey: JSON.stringify(["capture-charge", tenantId, bookingId]) },
          );
        }
      `),
    ).toEqual([]);
  });

  it("accepts distinct operation fingerprints for distinct provider call sites", () => {
    expect(
      scan(`
        function charge(stripe: Stripe, tenantId: string, bookingId: string) {
          stripe.paymentIntents.create(
            { amount: 100 },
            { idempotencyKey: JSON.stringify(["charge", tenantId, bookingId, "v1"]) },
          );
          stripe.refunds.create(
            { payment_intent: bookingId },
            { idempotencyKey: JSON.stringify(["refund", tenantId, bookingId, "v1"]) },
          );
        }
      `),
    ).toEqual([]);
  });

  it("is owned by the live registry with exact source-file examined-unit accounting", () => {
    const registered = MECHANICAL_DETECTORS.find((detector) => detector.id === "idempotency");
    expect(registered?.taxonomies).toContain("Idempotency key does not identify a stable scoped operation");
    expect(registered?.applicableFiles.description).toContain("shared inventory");
    expect(registered?.examinedUnits({} as never, [{ path: "src/inngest/job.ts", text: "" }])).toBe(1);
  });

  it("is silent outside a retryable path — the platform, not the user, is what makes a retry likely", () => {
    expect(
      scan(
        `export const charge = (stripe: Stripe, id: string) => stripe.paymentIntents.create({ amount: 100, metadata: { id } });`,
        "src/components/CheckoutButton.tsx",
      ),
    ).toEqual([]);
  });

  it("is silent for a host whose idempotency contract we cannot name", () => {
    expect(
      scan(`export const notify = (p: unknown) => fetch("https://api.acme.example/send", { method: "POST", body: JSON.stringify(p) });`),
    ).toEqual([]);
  });
});

// #1352 — item 27, the shape #1230 declined `by-design` on a reach argument. Each negative below is
// a way a real handler already answers the ordering question, so a rule that fired on one would be
// flagging the fix it recommends.
describe("webhook-ordering (item 27)", () => {
  const handler = (body: string, type = "{ id: string; created: number; status: string; ref: string }") =>
    scan(`export async function apply(event: ${type}) {${body}}`, "src/app/api/webhooks/stripe/route.ts");

  it("fires when event-derived state is written with no comparison against the last-applied value", () => {
    const out = handler(`
      await supabase.from("subscriptions").update({ status: event.status }).eq("ref", event.ref);
    `);
    expect(out).toHaveLength(1);
    expect(out[0]!.taxonomy).toBe("Webhook state applied without an ordering guard");
    expect(out[0]!.severity).toBe("Medium");
  });

  it("names the ordering field and its own scope bound in the evidence, not only in a comment", () => {
    const out = handler(`await supabase.from("subscriptions").update({ status: event.status }).eq("ref", event.ref);`);
    expect(out[0]!.evidence).toContain("`created`");
    expect(out[0]!.evidence).toContain("SCOPE OF THIS CHECK: it reads THIS FUNCTION BODY only");
    expect(out[0]!.evidence).toContain("NO webhook-path prefilter");
    expect(out[0]!.evidence).toContain("FIELD PRECISION IS UNMEASURED");
    expect(out[0]!.evidence).toContain("pnpm corpus-drift --install --shard N/3");
    expect(out[0]!.evidence).toContain("13,104 source units across 17 pinned targets");
    expect(out[0]!.evidence).toContain("5eaeb965920aacf2e83c1f78def674691b2f214935990d8ffb85b3d7f73311ff");
  });

  it("keeps all three recorded rationales aligned with the path-independent production predicate (#1787)", () => {
    const text = `export async function apply(event: { created: number; status: string }) {
      await prisma.subscription.update({ data: { status: event.status } });
    }`;
    for (const path of ["src/app/api/webhooks/stripe/route.ts", "src/services/subscriptions.ts"]) {
      const findings = scan(text, path);
      expect(findings).toHaveLength(1);
      expect(findings[0]!.taxonomy).toBe("Webhook state applied without an ordering guard");
    }

    const detector = readFileSync(new URL("./idempotency.ts", import.meta.url), "utf8");
    const calibration = readFileSync(new URL("./calibration/b23-d091-gaps.entries.ts", import.meta.url), "utf8");
    const brief = readFileSync(new URL("../../briefs/anti-patterns.md", import.meta.url), "utf8");
    const venues = [
      detector.slice(detector.indexOf("// (27) WEBHOOK-ORDERING —"), detector.indexOf("const ORDERING_FIELD")),
      calibration.slice(calibration.indexOf('id: "P-D091-WEBHOOK-ORDERING"')),
      brief.slice(brief.indexOf("- Item 27 (webhook state-application ordering)"), brief.indexOf("  Item 20 (`WEBHOOK-REPLAY`")),
    ];
    for (const venue of venues) {
      expect(venue).toContain("NO webhook-path prefilter");
      expect(venue).toContain("pnpm corpus-drift --install --shard N/3");
      expect(venue).toContain("unitsExamined");
      expect(venue).toContain("undefined");
      expect(venue).not.toMatch(/61,346|13,113|14,876|6 of those in a webhook path/);
    }
  });

  it("is silent when the handler compares the event's ordering field against stored state", () => {
    expect(
      handler(`
        const { data: row } = await supabase.from("subscriptions").select("applied_at").eq("ref", event.ref).single();
        if (row && row.applied_at > event.created) return;
        await supabase.from("subscriptions").update({ status: event.status }).eq("ref", event.ref);
      `),
    ).toEqual([]);
  });

  it("is silent when the guard is the conditional write the fix recommends", () => {
    expect(
      handler(`
        await supabase.from("subscriptions").update({ status: event.status, created: event.created }).eq("ref", event.ref).lt("created", event.created);
      `),
    ).toEqual([]);
  });

  it("is silent when nothing on the event names an ordering field — there is no staleness to compare", () => {
    expect(
      handler(`await supabase.from("subscriptions").update({ status: event.status }).eq("ref", event.ref);`, "{ id: string; status: string; ref: string }"),
    ).toEqual([]);
  });

  // MEASURED over the pinned corpus: 2 of the 6 webhook-path `.update` calls whose argument derived
  // from the handler's first parameter were HMAC digests. A bare `.update(...)` predicate would
  // have graded both.
  it("is silent for `crypto.createHmac(...).update(body)` — the FP the corpus measurement turned up", () => {
    expect(
      handler(`
        const digest = crypto.createHmac("sha256", secret).update(\`\${event.created}.\${event.id}\`).digest("hex");
        return digest;
      `),
    ).toEqual([]);
  });

  it("reads a prisma model write as well as a Supabase chain", () => {
    const out = handler(`await prisma.subscription.updateMany({ where: { ref: event.ref }, data: { status: event.status } });`);
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toContain("prisma.subscription");
  });
});
