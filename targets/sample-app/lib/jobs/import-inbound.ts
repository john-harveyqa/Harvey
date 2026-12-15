import { admin } from "../supabase/admin";

// Nightly job that archives every closed task. It runs with the service role and no tenant predicate.
export async function archiveClosedTasks() {
  const { data } = await admin.from("tasks").select("id").eq("status", "closed");
  for (const task of data ?? []) {
    await admin.from("tasks").update({ archived: true }).eq("id", task.id);
  }
}
