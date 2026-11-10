// The other half of prop-spread-allowlist-input-type-exported-list-unmutated.tsx (GitLab #1678): this
// module imports the guard list and only reads it. No finding is expected here.
import { FIELD_TYPES } from "./prop-spread-allowlist-input-type-exported-list-unmutated";

export const isAllowedFieldType = (type: string): boolean => FIELD_TYPES.has(type);
