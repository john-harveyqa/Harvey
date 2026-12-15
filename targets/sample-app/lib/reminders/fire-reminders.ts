import { admin } from "../supabase/admin";
import { sendReminder } from "./mailer";

// PLANT: each row is stamped after the send, so a retry or a second overlapping run re-sends every row whose stamp has
// not landed yet. A single-run test never sees it.
export async function fireTaskReminders() {
  const { data: due } = await admin.from("reminders").select("id, recipient").is("sent_at", null);
  for (const row of due ?? []) {
    await sendReminder(row.recipient as string);
    await admin.from("reminders").update({ sent_at: new Date().toISOString() }).eq("id", row.id);
  }
}
