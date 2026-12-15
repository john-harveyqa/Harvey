declare function fetchUser(id: string): { id: string };

export function getUser(id: string) {
  return fetchUser(id);
}
