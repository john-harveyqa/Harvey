import type { InputHTMLAttributes } from "react";

export function Field(props: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} />;
}
