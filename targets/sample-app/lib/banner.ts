export function renderBanner(tenant: string): string {
  return `<header class="banner">${tenant}</header>`;
}

export function renderFooter(): string {
  return "<footer>Tideboard</footer>";
}

export function buildReport(quarter: string): string {
  return `Report ${quarter}`;
}

export function computeTotal(values: number[]): number {
  return values.reduce((sum, v) => sum + v, 0);
}
