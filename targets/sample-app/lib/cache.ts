import { cache } from "./redis";

async function loadDashboard(tenantId: string, boardId: string) {
  return { tenantId, boardId, widgets: [] as string[] };
}

// PLANT: the cache key is derived from the board alone, so the first tenant to fill the entry serves its rows to every
// other tenant that asks for the same board id.
export async function getDashboard(tenantId: string, boardId: string) {
  const cached = await cache.get(`dashboard:${boardId}`);
  if (cached) return JSON.parse(cached);
  const fresh = await loadDashboard(tenantId, boardId);
  await cache.set(`dashboard:${boardId}`, JSON.stringify(fresh));
  return fresh;
}
