export function formatDate(value: string): string {
  return new Date(value).toISOString().slice(0, 10);
}

export function parseDate(value: string): Date {
  return new Date(value);
}
