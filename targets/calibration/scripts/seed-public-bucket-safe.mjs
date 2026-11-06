import { admin } from "../lib/supabaseAdmin";

// TRUE NEGATIVE (N-PRIVATE-BUCKET-TWIN, GitLab #1090): the benign twin of
// scripts/seed-public-bucket.mjs for harvey-public-bucket. The same createBucket call, but the
// bucket is created PRIVATE and objects are served through short-lived signed URLs. The rule
// matches only the literal `public: true` option; `public: false` is the form its message asks for.
export async function seedStorage() {
  await admin.storage.createBucket("documents", { public: false });
}

export async function latestReportLink() {
  const { data } = await admin.storage.from("documents").createSignedUrl("reports/latest.pdf", 300);
  return data?.signedUrl;
}
