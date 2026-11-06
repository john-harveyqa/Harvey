"use server";
import { headers } from "next/headers";
import { requirePermission } from "./lib/permissions";

// TRUE NEGATIVE (N-SERVER-ACTION-PERMISSION-TWIN, GitLab #1090): the benign twin of
// app/actions-auth.ts for harvey-server-action-noauth. The same 'use server' mutation shape, but
// the function calls requirePermission() — one of the three guard names the rule's
// pattern-not-inside recognises — before it writes, and checks the request Origin so
// harvey-csrf-missing stays silent too. Every other app/actions*.ts fixture carries a hit from the
// rule, so this file is the one that proves it stays silent on the guarded form.
export async function archiveInvoice(id: string) {
  const origin = headers().get("origin");
  if (origin !== process.env.APP_ORIGIN) throw new Error("Cross-origin request rejected");
  await requirePermission("invoices:archive");
  const { error } = await supabase.from("invoices").update({ archived: true }).eq("id", id);
  if (error) throw new Error(`archive failed: ${error.message}`);
}
