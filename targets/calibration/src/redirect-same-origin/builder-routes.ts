import { generatePath } from "react-router";

// Support module for the GitLab #1746 path-builder rows: builders shaped like carbon's
// apps/erp/app/utils/path.ts, read from ANOTHER file by harvey-open-redirect's cross-file pass. The
// same-origin ones begin with a literal `/` plus a path character (directly, through a module const,
// through generatePath, or through another builder), or with `#`. The others do not, and the rows
// that call them stay reported.
const x = "/x";
const root = "/";

export const routes = {
  to: {
    stockTransfer: (id: string) => generatePath(`${x}/stock-transfer/${id}`),
    shipment: (id: string) => `/x/shipment/${id}`,
    listing: `${x}/listing`,
    nested: {
      detail(id: string) {
        return "/x/detail/" + id;
      },
    },
    // NOT same-origin: the head is `/` and then the argument, the argument itself, or an absolute URL.
    rootJoin: (id: string) => `${root}${id}`,
    returnTo: (target: string) => generatePath(`${target}/done`),
    partner: "https://partner.example",
  },
};

export function detailsPath(kind: string, id: string) {
  switch (kind) {
    case "shipment":
      return `${routes.to.shipment(id)}?kind=${kind}`;
    default:
      return "#";
  }
}

export function backTo(target: string) {
  if (!target) return "/x";
  return `${target}?from=details`;
}
