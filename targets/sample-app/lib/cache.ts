interface Cache {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
}

const store = new Map<string, string>();
const cache: Cache = {
  async get(key) {
    return store.get(key) ?? null;
  },
  async set(key, value) {
    store.set(key, value);
  },
};

async function loadDashboard(tenantId: string, boardId: string) {
  return { tenantId, boardId, widgets: [] as string[] };
}

// The key is derived from the board alone, so the first tenant to fill the entry serves its rows to every other tenant.
export async function getDashboard(tenantId: string, boardId: string) {
  const cached = await cache.get(`dashboard:${boardId}`);
  if (cached) return JSON.parse(cached);
  const fresh = await loadDashboard(tenantId, boardId);
  await cache.set(`dashboard:${boardId}`, JSON.stringify(fresh));
  return fresh;
}
