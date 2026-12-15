interface Cache {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
}

const store = new Map<string, string>();

// An in-process stand-in for the shared cache client the tenant dashboards read through.
export const cache: Cache = {
  async get(key) {
    return store.get(key) ?? null;
  },
  async set(key, value) {
    store.set(key, value);
  },
};
