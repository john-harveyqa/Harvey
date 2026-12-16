import Embed from "../components/Embed";
import Widget from "../components/Widget";

// The page that mounts the two client components, so the browser reaches their sinks: Widget writes the `q` query
// parameter to innerHTML and Embed writes the URL fragment to document.write.
export default function Widgets() {
  return (
    <main>
      <Widget />
      <Embed />
    </main>
  );
}
