import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const dir = join(__dirname, "..", "supabase", "migrations");
const sql = readdirSync(dir)
  .filter((name) => name.endsWith(".sql"))
  .sort()
  .map((name) => readFileSync(join(dir, name), "utf8"))
  .join("\n");
const policy = (name: string) => new RegExp(`create policy ${name}\\s+on storage\\.objects[^;]*;`, "i").exec(sql)?.[0];

describe("the storage policies the migrations apply", () => {
  it("lets a signed-in user insert only under a first path segment equal to their own user id", () => {
    const upload = policy("storage_owner_upload");
    expect(upload).toMatch(/for insert/i);
    expect(upload).toMatch(/to authenticated/i);
    expect(upload).toMatch(/with check \(\(storage\.foldername\(name\)\)\[1\] = \(select auth\.uid\(\)\)::text\)/i);
  });

  it("names no bucket in the upload policy, so the per-bucket policy count of the public buckets stays as it was", () => {
    expect(policy("storage_owner_upload")).not.toMatch(/bucket_id/i);
  });

  it("still opens every object of the private exports bucket to anon for reading (the planted defect)", () => {
    const read = policy("exports_read_anon");
    expect(read).toMatch(/for select/i);
    expect(read).toMatch(/to anon/i);
    expect(read).toMatch(/using \(bucket_id = 'exports'\)/i);
  });
});
