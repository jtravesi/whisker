import {
  forwardRef,
  useId,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
} from "react";

import { Icon, type IconName } from "./icons.tsx";
import s from "./ui.module.css";

type Variant = "primary" | "secondary" | "ghost" | "danger";

export function cx(...names: (string | false | null | undefined)[]): string {
  return names.filter(Boolean).join(" ");
}

export function Button({
  variant = "primary",
  full = false,
  compact = false,
  icon,
  className,
  children,
  type = "button",
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: Variant;
  full?: boolean;
  compact?: boolean;
  icon?: IconName;
}) {
  return (
    <button
      type={type}
      className={cx(
        s.button,
        variant !== "primary" && s[variant],
        full && s.full,
        compact && s.compact,
        className,
      )}
      {...rest}
    >
      {icon && <Icon name={icon} />}
      {children}
    </button>
  );
}

type FieldProps = InputHTMLAttributes<HTMLInputElement> & {
  label: string;
  hint?: string;
  error?: string | undefined;
  mono?: boolean;
};

/**
 * Label wrapping its input, as in the designs. The accessible name is the
 * label text only; hint and error are descriptions, and errors are announced.
 */
export const Field = forwardRef<HTMLInputElement, FieldProps>(function Field(
  { label, hint, error, mono = false, className, ...input },
  ref,
) {
  const id = useId();
  const described = error ? `${id}-error` : hint ? `${id}-hint` : undefined;
  return (
    <label className={s.field}>
      <span id={`${id}-label`}>{label}</span>
      <input
        ref={ref}
        className={cx(s.input, mono && s.code, className)}
        aria-labelledby={`${id}-label`}
        aria-describedby={described}
        aria-invalid={error ? true : undefined}
        {...input}
      />
      {hint && !error && (
        <span id={`${id}-hint`} className={s.hint}>
          {hint}
        </span>
      )}
      {error && (
        <span id={`${id}-error`} role="alert" className={s.fieldError}>
          <Icon name="alert" size={14} />
          {error}
        </span>
      )}
    </label>
  );
});

type Tone = "error" | "info" | "warning" | "success";
const toneClass: Record<Tone, string | undefined> = {
  error: s.noticeError,
  info: s.noticeInfo,
  warning: s.noticeWarning,
  success: s.noticeSuccess,
};

export function Notice({
  tone,
  icon,
  children,
}: {
  tone: Tone;
  icon: IconName;
  children: ReactNode;
}) {
  return (
    <div role={tone === "error" ? "alert" : "status"} className={cx(s.notice, toneClass[tone])}>
      <Icon name={icon} size={18} />
      <span>{children}</span>
    </div>
  );
}

export function Chip({
  tone,
  icon,
  children,
}: {
  tone: "neutral" | "success" | "accent" | "violet" | "warning" | "danger";
  icon?: IconName;
  children: ReactNode;
}) {
  const cls = {
    neutral: s.chipNeutral,
    success: s.chipSuccess,
    accent: s.chipAccent,
    violet: s.chipViolet,
    warning: s.chipWarning,
    danger: s.chipDanger,
  }[tone];
  return (
    <span className={cx(s.chip, cls)}>
      {icon && <Icon name={icon} size={13} />}
      {children}
    </span>
  );
}

export function SrOnly({ children }: { children: ReactNode }) {
  return <span className={s.srOnly}>{children}</span>;
}

export { s as ui };
