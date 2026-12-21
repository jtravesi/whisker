import { forwardRef, useId } from "react";

import { Icon } from "../../components/icons.tsx";
import { cx, ui } from "../../components/ui.tsx";
import {
  CVSS_LABELS,
  DESCRIPTION_COUNTER_FROM,
  DESCRIPTION_MAX,
  LANGUAGE_LABELS,
  type CvssVersion,
  type ReportLanguage,
} from "./format.ts";
import { Select } from "./parts.tsx";
import s from "./projects.module.css";

// Form fields shared by New project and Settings (designs: ProjectsStates,
// ProjectSettings).

/** Project name with its format hint or error (designs: ProjectsStates, ProjectSettings). */
export const NameField = forwardRef<
  HTMLInputElement,
  { value: string; onChange: (v: string) => void; error: string }
>(function NameField({ value, onChange, error }, ref) {
  const id = useId();
  return (
    <label className={s.field}>
      <span id={`${id}-label`}>Name</span>
      <input
        ref={ref}
        aria-labelledby={`${id}-label`}
        type="text"
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
        maxLength={64}
        className={cx(ui.input, s.nameInput, error && s.invalid)}
        aria-invalid={error ? true : undefined}
        aria-describedby={`${id}-help`}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      {error ? (
        <span id={`${id}-help`} role="alert" className={s.fieldError}>
          <Icon name="alert" size={14} />
          {error}
        </span>
      ) : (
        <span id={`${id}-help`} className={s.hint}>
          3–64 characters: lowercase letters, digits and hyphens, e.g.{" "}
          <span className={s.mono}>acme-webshop</span>.
        </span>
      )}
    </label>
  );
});

/** Optional description, up to 500 characters, counter from 450. */
export function DescriptionField({
  value,
  onChange,
}: {
  value: string;
  onChange: (v: string) => void;
}) {
  const id = useId();
  const length = [...value].length;
  return (
    <label className={s.field}>
      <span>
        <span id={`${id}-label`}>Description</span> <span className={s.optional}>Optional</span>
      </span>
      <textarea
        aria-labelledby={`${id}-label`}
        rows={3}
        maxLength={DESCRIPTION_MAX}
        className={s.textarea}
        aria-describedby={`${id}-help`}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      <span className={s.hintRow}>
        <span id={`${id}-help`} className={s.hint}>
          Up to 500 characters.
        </span>
        {length >= DESCRIPTION_COUNTER_FROM && (
          <span aria-live="polite" className={s.counter}>
            {length} / {DESCRIPTION_MAX}
          </span>
        )}
      </span>
    </label>
  );
}

/** Report language and CVSS version selects. */
export function SettingsFields({
  language,
  cvss,
  onLanguage,
  onCvss,
}: {
  language: ReportLanguage;
  cvss: CvssVersion;
  onLanguage: (v: ReportLanguage) => void;
  onCvss: (v: CvssVersion) => void;
}) {
  return (
    <div className={s.twoCols}>
      <Select
        label="Report language"
        fieldClassName={s.field}
        value={language}
        onChange={(e) => onLanguage(e.target.value as ReportLanguage)}
      >
        {(Object.keys(LANGUAGE_LABELS) as ReportLanguage[]).map((l) => (
          <option key={l} value={l}>
            {LANGUAGE_LABELS[l]}
          </option>
        ))}
      </Select>
      <Select
        label="CVSS version shown"
        fieldClassName={s.field}
        value={cvss}
        onChange={(e) => onCvss(e.target.value as CvssVersion)}
      >
        {(Object.keys(CVSS_LABELS) as CvssVersion[]).map((v) => (
          <option key={v} value={v}>
            {CVSS_LABELS[v]}
          </option>
        ))}
      </Select>
    </div>
  );
}
