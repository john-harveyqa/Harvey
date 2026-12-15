export function makeId(): string {
  return `${Date.now()}-${Math.random()}`;
}

export function requestId(): string {
  return Math.random().toString(36).slice(2, 10);
}

export function uuid(): string {
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === "x" ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

export function dedupe(arr: number[]): number[] {
  return arr.filter((v, i, a) => a.indexOf(v) === i);
}

export function flatten<T>(rows: T[][]): T[] {
  return rows.reduce((acc, row) => acc.concat(row), [] as T[]);
}

export function shuffle<T>(arr: T[]): T[] {
  return [...arr].sort(() => Math.random() - 0.5);
}

export function settingsChanged(prev: object, next: object): boolean {
  return JSON.stringify(prev) !== JSON.stringify(next);
}

export function hashString(s: string): number {
  let h = 0;
  for (let i = 0; i < s.length; i++) {
    h = (h << 5) - h + s.charCodeAt(i);
    h |= 0;
  }
  return h;
}

export function get(obj: Record<string, unknown>, path: string): unknown {
  return path.split(".").reduce<any>((o, k) => (o == null ? undefined : o[k]), obj);
}

export async function fetchAllPosts(supabase: { from(t: string): { select(c: string): { range(a: number, b: number): Promise<{ data: unknown[] | null }> } } }) {
  const pageSize = 1000;
  let offset = 0;
  let rows: unknown[] = [];
  let hasMore = true;
  while (hasMore) {
    const { data } = await supabase.from("posts").select("*").range(offset, offset + pageSize - 1);
    rows = rows.concat(data ?? []);
    hasMore = (data?.length ?? 0) === pageSize;
    offset += pageSize;
  }
  return rows;
}

// Flattens a list of lists by spreading the accumulator on every step.
export function flattenLists<T>(lists: T[][]): T[] {
  return lists.reduce((all, list) => [...all, ...list], [] as T[]);
}
