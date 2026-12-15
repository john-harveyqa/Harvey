import { admin } from "../supabase/admin";

interface ProviderEvent {
  id: string;
  type: string;
  created: number;
  status: string;
  customerRef: string;
}

// Records the delivery before doing the work it guards: a crash in between makes the provider's retry look like a duplicate.
export async function processProviderEvent(event: ProviderEvent) {
  await admin.from("webhook_events").insert({ event_id: event.id, kind: event.type, received_at: event.created });
  await applySubscriptionEvent(event);
}

// Writes the event's status with no comparison against the last applied event, so an older delivery overwrites newer state.
export async function applySubscriptionEvent(event: ProviderEvent) {
  const { data: receipt } = await admin.from("webhook_events").select("event_id").eq("event_id", event.id).maybeSingle();
  if (receipt) return;
  await admin.from("subscriptions").update({ status: event.status }).eq("customer_ref", event.customerRef);
}
