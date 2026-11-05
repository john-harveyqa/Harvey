import { redirect } from "@remix-run/node";
import { validator } from "@rvf/zod";
import { z } from "zod";

const switchValidator = z.object({ companyId: z.string(), redirectTo: z.string() });

// PLANTED BUG (P-FORMDATA-WHOLE-VALIDATOR, GitLab #1589): carbon's dominant action idiom. The whole
// request FormData goes through remix-validated-form's `validator(schema).validate(...)`, and a field
// of `validation.data` becomes the redirect target. The schema checks only that it is a string.
export async function action({ request }: { request: Request }) {
  const validation = await validator(switchValidator).validate(await request.formData());
  if (validation.error) return { error: "invalid" };
  throw redirect(validation.data.redirectTo);
}
