// OWASP Next.js Security CS, "Scope Caches to Their Audiences": "Use caches that can serve a response
// before per-request application authorization, such as ISR or getStaticProps, only for data the full
// cache audience may read." This page is prerendered and revalidated, and its props are every
// customer's invoices, so the first visitor to any route instance receives data meant for staff only.
import { db } from "../lib/db";

export async function getStaticProps() {
  const invoices = await db.invoice.findMany({ include: { customer: true } });
  return { props: { invoices }, revalidate: 60 };
}

export default function AllInvoices({ invoices }: { invoices: unknown[] }) {
  return <p>{invoices.length} invoices</p>;
}
