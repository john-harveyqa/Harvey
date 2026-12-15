import _ from "lodash";
import moment from "moment";
import { readFileSync } from "node:fs";
import { admin } from "./supabase/admin";

interface Order {
  id: string;
  customerId: string;
  total: number;
}
interface Customer {
  id: string;
  name: string;
}

// Imports the whole of lodash and moment for two small jobs.
export function summarize(rows: { created: string; amount: number }[]) {
  const grouped = _.groupBy(rows, (r) => moment(r.created).format("YYYY-MM"));
  return _.mapValues(grouped, (g) => _.sumBy(g, "amount"));
}

// A query per user inside a loop.
export async function orderTotals(users: { id: string }[]) {
  const totals: Record<string, number> = {};
  for (const user of users) {
    const { data } = await admin.from("orders").select("id, total_cents").eq("user_id", user.id).limit(100);
    totals[user.id] = (data ?? []).reduce((sum, o) => sum + (o.total_cents as number), 0);
  }
  return totals;
}

// n orders x m customers.
export function enrichOrders(orders: Order[], customers: Customer[]) {
  return orders.map((o) => ({
    ...o,
    customer: customers.find((c) => c.id === o.customerId),
  }));
}

export function withDefaults(config: Record<string, unknown>) {
  const copy = JSON.parse(JSON.stringify(config));
  copy.updatedAt = "now";
  return copy;
}

// No limit and no column list: every message, every column.
export async function listMessages(conversationId: string) {
  const { data } = await admin.from("messages").select("*").eq("conversation_id", conversationId);
  return data ?? [];
}

// Blocks the event loop on every request.
export function exportTemplate(): string {
  return readFileSync("./templates/export.csv", "utf8");
}
