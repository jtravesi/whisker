import { useId, useRef, useState, type ReactNode, type SelectHTMLAttributes } from "react";

import { Icon, type IconName } from "../../components/icons.tsx";
import { Button, cx, Field, ui } from "../../components/ui.tsx";
import { formatDate } from "../projects/format.ts";
import p from "../projects/projects.module.css";
import { useFilePicker } from "../scans/DropZone.tsx";
import { ErrorLine, Option } from "../targets/formParts.tsx";
import { hostText, type Target } from "../targets/format.ts";
import type { Host } from "../targets/scope.ts";
import type { Draft, Errors, PickedFile } from "./form.ts";
import { fieldErrorText, type SavedCredential, type TestUser } from "./format.ts";
import s from "./testusers.module.css";

// Parts of the test user form (design: TestUserForm).

/** The form, as its sections see it. */
export interface Form {
  draft: Draft;
  /** Changes what is written, and forgets the errors of what is corrected. */
  set: (change: Partial<Draft>, ...corrected: string[]) => void;
  errors: Errors;
  target: Target;
  saved: TestUser | null;
  /** A saved credential that stays, unless the person asks to replace it. */
  kept: (key: string) => SavedCredential | undefined;
  /** Whether it would stay if nothing is typed. */
  canKeep: (key: string) => boolean;
  replace: (key: string) => void;
}

/** "03 Mar 2027 by jdoe" */
export const savedOn = (c: SavedCredential) => `${formatDate(c.set_at)} by ${c.set_by}`;

/** "Password set · 3 Mar 2027 by jdoe", and Replace. */
export function CredentialSet({
  what,
  credential,
  onReplace,
}: {
  /** "Password" */
  what: string;
  credential: SavedCredential;
  onReplace: () => void;
}) {
  return (
    <div className={cx(s.box, s.set)}>
      <span className={s.setText}>
        <Icon name="lock" size={15} />
        <span>
          <strong>{what} set</strong> <span className={s.when}>· {savedOn(credential)}</span>
        </span>
      </span>
      <Button
        variant="secondary"
        className={s.small}
        aria-label={`Replace ${what.toLowerCase()}`}
        onClick={onReplace}
      >
        Replace
      </Button>
    </div>
  );
}

const KEEPS = "Leave it empty to keep the saved one.";

/** A credential of one line: what is typed, or that there is a saved one. */
export function SecretField({
  form,
  label,
  credential,
  value,
  error,
  hint,
  onChange,
}: {
  form: Form;
  label: string;
  /** Its key among the saved ones; without it, it is never kept. */
  credential?: string;
  value: string;
  error: string | undefined;
  hint?: string;
  onChange: (value: string) => void;
}) {
  const kept = credential === undefined ? undefined : form.kept(credential);
  if (credential !== undefined && kept) {
    return (
      <div className={ui.field}>
        <span>{label}</span>
        <CredentialSet what={label} credential={kept} onReplace={() => form.replace(credential)} />
      </div>
    );
  }
  const keeps = credential !== undefined && form.canKeep(credential) ? KEEPS : undefined;
  const help = keeps ?? hint;
  return (
    <Field
      type="password"
      label={label}
      // Never the password of whoever is signed in to whisker.
      autoComplete="new-password"
      spellCheck={false}
      value={value}
      error={error}
      {...(help === undefined ? {} : { hint: help })}
      onChange={(e) => onChange(e.target.value)}
    />
  );
}

/** A select without a visible label, in a row of its own. */
export function Pick({
  label,
  width,
  ...rest
}: SelectHTMLAttributes<HTMLSelectElement> & { label: string; width: number }) {
  return (
    <span className={p.selectWrap} style={{ width, flex: "none" }}>
      <select aria-label={label} className={p.select} {...rest} />
      <span className={p.chevron}>
        <Icon name="chevronDown" />
      </span>
    </span>
  );
}

/** Radio buttons in one line. */
export function Radios<T extends string>({
  legend,
  options,
  value,
  onChange,
}: {
  legend: string;
  options: Record<T, string>;
  value: T;
  onChange: (v: T) => void;
}) {
  const id = useId();
  return (
    <div role="radiogroup" aria-labelledby={id} className={s.radios}>
      <span id={id} className={s.label}>
        {legend}
      </span>
      {(Object.keys(options) as T[]).map((key) => (
        <label key={key}>
          <input type="radio" name={id} checked={value === key} onChange={() => onChange(key)} />
          {options[key]}
        </label>
      ))}
    </div>
  );
}

/** Which hosts receive something. */
export function SentTo({
  hosts,
  signInHosts = [],
  chosen,
  error,
  onChange,
}: {
  hosts: Host[];
  signInHosts?: Host[];
  chosen: string[];
  error: string | undefined;
  onChange: (hosts: string[]) => void;
}) {
  const box = (h: Host, signIn: boolean) => {
    const text = hostText(h);
    return (
      <Option
        key={text}
        title={text}
        hint={signIn ? "Sign-in host" : undefined}
        checked={chosen.includes(text)}
        onChange={(on) => onChange(on ? [...chosen, text] : chosen.filter((x) => x !== text))}
      />
    );
  };
  return (
    <fieldset className={s.group}>
      <legend>Sent to</legend>
      <div className={s.hosts}>
        {hosts.map((h) => box(h, false))}
        {signInHosts.map((h) => box(h, true))}
      </div>
      <ErrorLine>{error}</ErrorLine>
    </fieldset>
  );
}

/** A chosen or saved file, and the button that changes it. */
export function FileBox({
  icon,
  name,
  detail,
  wrong = false,
  action,
  onAction,
}: {
  icon: IconName;
  name: string;
  detail: ReactNode;
  wrong?: boolean;
  action: string;
  onAction: () => void;
}) {
  return (
    <div className={cx(s.box, wrong && s.wrong)}>
      <span className={s.file}>
        <Icon name={icon} size={18} />
        <span className={s.boxText}>
          <span className={s.fileName}>{name}</span>
          <span className={ui.hint}>{detail}</span>
        </span>
      </span>
      <Button variant="secondary" className={s.small} onClick={onAction}>
        {action}
      </Button>
    </div>
  );
}

/** A file that is a credential: it is read here and sent when saving. */
export function useSecretFile({
  label,
  accept,
  field,
  maxBytes,
  read,
  onRead,
}: {
  label: string;
  accept: string;
  field: "script" | "certificate";
  maxBytes: number;
  read: (file: File) => Promise<string>;
  onRead: (file: PickedFile) => void;
}) {
  const [problem, setProblem] = useState("");
  // Of two files chosen in a row, the last one stays.
  const last = useRef<File | null>(null);
  async function take(file: File) {
    last.current = file;
    setProblem("");
    if (file.size > maxBytes) {
      setProblem(fieldErrorText({ field, reason: "out_of_range" }));
      return;
    }
    try {
      const content = await read(file);
      if (last.current === file) onRead({ name: file.name, size: file.size, content });
    } catch {
      setProblem("This file could not be read. Choose it again.");
    }
  }
  const onFile = (file: File) => void take(file);
  return { ...useFilePicker(label, accept, onFile), take: onFile, problem };
}
