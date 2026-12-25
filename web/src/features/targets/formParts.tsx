import { useId, type ReactNode } from "react";

import { Icon } from "../../components/icons.tsx";
import { cx, ui } from "../../components/ui.tsx";
import s from "./targets.module.css";

// Parts of the full-page forms: targets (design: TargetForm) and their test
// users (design: TestUserForm).

export function ErrorLine({ id, children }: { id?: string; children: string | undefined }) {
  if (!children) return null;
  return (
    <span id={id} role="alert" className={ui.fieldError}>
      <Icon name="alert" size={14} />
      {children}
    </span>
  );
}

export function Section({
  id,
  title,
  hint,
  signIn = false,
  children,
}: {
  /** To lead to it. */
  id?: string;
  title: string;
  hint?: string;
  /** For the hosts used only to sign in. */
  signIn?: boolean;
  children: ReactNode;
}) {
  return (
    <fieldset id={id} className={cx(s.card, s.section, signIn && s.signIn)}>
      <legend className={s.sectionTitle}>
        {signIn && <Icon name="key" size={16} />}
        {title}
      </legend>
      {hint && <span className={s.sectionHint}>{hint}</span>}
      {children}
    </fieldset>
  );
}

export function Add({
  label,
  disabled,
  onClick,
}: {
  label: string;
  disabled: boolean;
  onClick: () => void;
}) {
  return (
    <button type="button" className={s.add} disabled={disabled} onClick={onClick}>
      <Icon name="plus" size={15} />
      {label}
    </button>
  );
}

export function Remove({ label, onClick }: { label: string; onClick?: (() => void) | undefined }) {
  return (
    <button
      type="button"
      className={s.remove}
      aria-label={label}
      disabled={!onClick}
      onClick={onClick}
    >
      <Icon name="trash" />
    </button>
  );
}

/** A checkbox or a radio button with its explanation, in a box of its own. */
export function Option({
  type = "checkbox",
  name,
  title,
  hint,
  checked,
  onChange,
}: {
  type?: "checkbox" | "radio";
  name?: string;
  title: ReactNode;
  hint?: string | undefined;
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  const id = useId();
  return (
    <label className={cx(s.check, type === "radio" && checked && s.checkOn)}>
      <input
        type={type}
        name={name}
        checked={checked}
        aria-labelledby={`${id}-title`}
        aria-describedby={hint ? `${id}-hint` : undefined}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span className={s.checkText}>
        <span id={`${id}-title`} className={s.checkTitle}>
          {title}
        </span>
        {hint && (
          <span id={`${id}-hint`} className={s.note}>
            {hint}
          </span>
        )}
      </span>
    </label>
  );
}
