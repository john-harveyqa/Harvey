// force-dynamic never caches, so the revalidate window below is dead config.
export const dynamic = "force-dynamic";
export const revalidate = 3600;

export default function ReportsPage() {
  return <div>Reports</div>;
}
