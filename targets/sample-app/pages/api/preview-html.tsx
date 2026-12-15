import type { NextApiRequest, NextApiResponse } from "next";
import { renderToStaticMarkup } from "react-dom/server";

// PLANT: a request value reaches dangerouslySetInnerHTML unsanitized while the server renders an email preview: reflected XSS.
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const html = renderToStaticMarkup(<div dangerouslySetInnerHTML={{ __html: String(req.query.html ?? "") }} />);
  res.setHeader("Content-Type", "text/html");
  res.send(html);
}
