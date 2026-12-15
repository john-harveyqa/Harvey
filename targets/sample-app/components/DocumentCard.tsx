"use client";

export function DocumentCard(props: Record<string, unknown>) {
  return <article><h2>{String(props.title ?? "")}</h2><p>{String(props.body ?? "")}</p></article>;
}
