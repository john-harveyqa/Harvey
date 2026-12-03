export const COMPARED_TOKENS_FILE: string;
export const COMPARED_TOKEN_LIMIT: number;
export function primeIgnorePatterns(
  tokenizer: { getSupportedFormats: () => string[]; createTokenMapBasedOnCode: (id: string, data: string, format: string, options: object) => unknown },
  ignorePattern: readonly string[],
): void;
export function primeOnFirstRead(tokenizer: object, primed?: (options: Record<string, unknown>) => void): boolean;
export function writeComparedTokens(tokenizer: object, options: object, outDir: string): void;
