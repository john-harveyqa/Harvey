import { admin } from "../supabase/admin";

export async function runBatch(batch: string): Promise<void> {
  await admin.from("batches").insert({ label: batch });
}

// Runs a tenant's invoice batches while budget remains. The budget is read once, before the loop, and never again.
export async function runMonthlyBatches(tenantId: string, batches: string[]) {
  const { data: budget } = await admin.from("budgets").select("remaining_cents").eq("tenant_id", tenantId).single();

  for (const batch of batches) {
    if ((budget?.remaining_cents ?? 0) < 100) break;
    await runBatch(batch);
  }
}
