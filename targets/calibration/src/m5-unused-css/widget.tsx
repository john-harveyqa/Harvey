import styles from "./styles/panel.module.css";
import "./styles/app.css";
import "./styles/dynamic.css";

// The reference population for the M5 unused-CSS fixtures: `used-card` is a literal class,
// `styles.titleBar` / `styles["row-gap"]` are the two CSS Module reference forms, and the
// button's template literal records a dynamic prefix that keeps dynamic.css's selector out of the
// report. (Do not name that selector here — a comment is reference text too.)
export function Widget({ variant, children }: { variant: string; children: string }) {
  return (
    <div className="used-card">
      <h2 className={styles.titleBar}>{children}</h2>
      <p className={styles["row-gap"]}>{children}</p>
      <button type="button" className={`btn-${variant}`}>{children}</button>
    </div>
  );
}
