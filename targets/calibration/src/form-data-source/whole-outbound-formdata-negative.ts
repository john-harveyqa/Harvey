import { redirect } from "@remix-run/node";
import { validator } from "@rvf/zod";
import { z } from "zod";

const receiptSchema = z.object({ next: z.string(), file: z.instanceof(Blob) });

// BENIGN (N-FORMDATA-WHOLE-OUTBOUND, GitLab #1589): a FormData the SERVER built, flattened and run
// through the same validator the request idiom uses. Every field is the server's own, so neither the
// flattened object nor the validator's output is request input. A widening of the #1589 arms from the
// request-bound receiver to any FormData fails this row.
export async function finishUpload(pdf: Blob) {
  const formData = new FormData();
  formData.append("next", "/x/receipts");
  formData.append("file", pdf);
  const fields = Object.fromEntries(formData);
  const validation = await validator(receiptSchema).validate(formData);
  if (validation.error) throw redirect(String(fields.next));
  throw redirect(validation.data.next);
}
