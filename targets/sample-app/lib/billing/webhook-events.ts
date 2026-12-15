import { admin } from "../supabase/admin";

interface ProviderEvent {
  id: string;
  type: string;
  created: number;
  status: string;
  customerRef: string;
}

// PLANT: records the delivery before doing the work it guards, so a crash in between makes the provider's retry look
// like a duplicate and the work is never done.
export async function processProviderEvent(event: ProviderEvent) {
  await admin.from("webhook_events").insert({ event_id: event.id, kind: event.type, received_at: event.created });
  await applyInvoiceEvent(event);
}

async function applyInvoiceEvent(event: ProviderEvent) {
  await admin.from("invoices").update({ status: event.status }).eq("id", event.customerRef);
}

// PLANT: webhook state applied without an ordering guard. The receipt row stops the same event firing twice, and does
// nothing about an older event arriving after a newer one: the status is written with no comparison against the time
// or version of the last applied event.
export async function applySubscriptionEvent(event: ProviderEvent) {
  const { data: receipt, error: receiptLookupError } = await admin
    .from("webhook_events")
    .select("event_id")
    .eq("event_id", event.id)
    .maybeSingle();
  if (receiptLookupError) throw receiptLookupError;
  if (receipt) return;

  const { error } = await admin.from("subscriptions").update({ status: event.status }).eq("customer_ref", event.customerRef);
  if (error) throw error;

  const { error: receiptInsertError } = await admin
    .from("webhook_events")
    .insert({ event_id: event.id, received_at: event.created });
  if (receiptInsertError) throw receiptInsertError;
}
