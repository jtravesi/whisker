import markDark from "../../../docs/brand/logo-mark-dark.svg";
import markLight from "../../../docs/brand/logo-mark-light.svg";
import s from "./Logo.module.css";

/** Brand mark from docs/brand (used as-is) and the lowercase wordmark. */
export function Logo({ size = 26, wordmark = true }: { size?: number; wordmark?: boolean }) {
  const h = Math.round((size * 74) / 68);
  return (
    <span className={s.logo}>
      <img src={markDark} width={size} height={h} alt="" className={s.dark} />
      <img src={markLight} width={size} height={h} alt="" className={s.light} />
      {wordmark && <span className={s.word}>whisker</span>}
    </span>
  );
}
