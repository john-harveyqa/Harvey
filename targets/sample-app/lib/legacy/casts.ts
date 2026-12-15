interface Account {
  id: string;
}

const raw: unknown = JSON.parse("{\"id\":\"a1\"}");

export const uncheckedAny = raw as any as Account;
export const collapsedChain = raw as unknown as Account as { id: string; extra?: never };

// @ts-ignore
export const silentlySuppressed: number = raw;
