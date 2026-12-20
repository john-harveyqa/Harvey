import js from "@eslint/js";
import tseslint from "typescript-eslint";

// The sample's lint is a small, ordinary baseline: ESLint's core recommended rules over the app's TypeScript source.
// It is deliberately not type-aware and does not run typescript-eslint's recommended set, so it makes no claim about the planted defects,
// which ANSWER-KEY.md lists and the audit's own modules find.
export default tseslint.config(
  { ignores: [".next/**", "node_modules/**", "coverage/**", "supabase/functions/**", "lib/db/database.types.ts"] },
  {
    files: ["**/*.{ts,tsx}"],
    extends: [js.configs.recommended],
    languageOptions: { parser: tseslint.parser },
    rules: {
      // TypeScript checks these itself (`npm run typecheck`), and the core rules misread type-only declarations.
      "no-undef": "off",
      "no-unused-vars": "off",
      // The planted defects of ANSWER-KEY.md include empty handlers, a dead assignment, a pass-through try/catch and a constant
      // condition. Harvey's own modules report them, and an autofix or an edit here would move planted lines, so lint leaves them alone.
      "no-empty": "off",
      "no-useless-assignment": "off",
      "no-useless-catch": "off",
      "no-constant-condition": "off",
    },
  },
);
