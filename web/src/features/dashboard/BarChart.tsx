import { Link } from "react-router";

import { cx } from "../../components/ui.tsx";
import { formatCount } from "../scans/format.ts";
import s from "./dashboard.module.css";

export interface Bar {
  key: string;
  label: string;
  count: number;
  /** The list of what it counts. */
  to: string;
  /** Class that sets the colour; the accent by default. */
  fill?: string | undefined;
}

/**
 * Horizontal bars, scaled to the highest count (design: Dashboard). Each has
 * its name and number as text, so the bar itself is decoration.
 */
export function BarChart({ bars, labels }: { bars: Bar[]; labels?: "medium" | "wide" }) {
  const max = Math.max(1, ...bars.map((b) => b.count));
  return (
    <ul className={s.bars}>
      {bars.map((b) => (
        <li key={b.key}>
          <Link
            to={b.to}
            className={cx(
              s.bar,
              labels === "medium" && s.barMedium,
              labels === "wide" && s.barWide,
            )}
          >
            <span className={s.barLabel} title={b.label}>
              {b.label}
            </span>{" "}
            <span aria-hidden="true" className={s.track}>
              <span className={cx(s.fill, b.fill)} style={{ width: `${(100 * b.count) / max}%` }} />
            </span>
            <span className={s.barCount}>{formatCount(b.count)}</span>
          </Link>
        </li>
      ))}
    </ul>
  );
}
