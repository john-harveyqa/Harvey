import ejs from "ejs";

// TRUE NEGATIVE (N-TEMPLATE-CONSTANT-TWIN, GitLab #1090): the benign twin of pages/api/render.js
// for harvey-template-injection. The same ejs.render() sink, but the TEMPLATE is a module constant
// and the request value is passed only as escaped template DATA. The rule's taint sink is the
// first argument (the template source); a constant there is never tainted.
const GREETING = "<p>Hello, <%= name %>!</p>";

export default function handler(req, res) {
  const html = ejs.render(GREETING, { name: req.body.name });
  res.status(200).send(html);
}
