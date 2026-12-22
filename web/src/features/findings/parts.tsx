import { useEffect, useState, type ReactNode } from "react";

import { Icon } from "../../components/icons.tsx";
import { cx, Notice, SrOnly } from "../../components/ui.tsx";
import s from "./findings.module.css";
import {
  COUNTED,
  SEVERITY_LABELS,
  snippetLines,
  type Finding,
  type ShownScore,
  type OpenFindings,
  type Severity,
} from "./format.ts";

const SEVERITY_CLASS: Record<Severity, string | undefined> = {
  critical: s.critical,
  high: s.high,
  medium: s.medium,
  low: s.low,
  none: s.none,
};

/** Severity chip: dot and name, never colour alone (designs: Findings, FindingDetail). */
export function SeverityChip({ severity, large = false }: { severity: Severity; large?: boolean }) {
  return (
    <span className={cx(s.severity, large && s.severityLarge, SEVERITY_CLASS[severity])}>
      <span aria-hidden="true" className={s.dot} />
      {SEVERITY_LABELS[severity]}
    </span>
  );
}

/** "est." next to a score its source did not publish (design: Findings, CVSS column). */
export function EstimatedTag({ score }: { score: ShownScore }) {
  if (!score.estimated) return null;
  return (
    <span
      className={s.estimated}
      title={
        score.basis === "severity"
          ? "Estimated: derived from the severity, no CVSS vector is published"
          : "Estimated: derived from the other CVSS version"
      }
    >
      est.
    </span>
  );
}

/** C/H/M/L counts of the projects list; zeros are shown (design: ProjectsStates). */
export function SeverityCounts({ counts }: { counts: OpenFindings }) {
  return (
    <span className={s.counts}>
      {COUNTED.map(({ key, letter }) => (
        <span key={key} title={SEVERITY_LABELS[key]} className={cx(s.count, SEVERITY_CLASS[key])}>
          <span aria-hidden="true">{letter}</span>
          <SrOnly>{SEVERITY_LABELS[key]}</SrOnly>
          {counts[key]}
        </span>
      ))}
    </span>
  );
}

/**
 * The stored snippet with line numbers. The snippet holds the lines the tool
 * matched, so every line is highlighted. Plain text only (SEC-16).
 */
export function CodePanel({ location }: { location: Finding["location"] }) {
  const lines = snippetLines(location);
  const { start_line: first = 0, end_line: last = 0 } = location;
  if (lines.length === 0) {
    return <p className={s.noCode}>The tool reported no code for this finding.</p>;
  }
  return (
    <pre className={s.code}>
      {lines.map(({ n, text }) => (
        <div key={n} className={cx(s.codeLine, n >= first && n <= last && s.codeHit)}>
          <span aria-hidden="true" className={s.lineNo}>
            {n}
          </span>
          <span className={s.lineText}>{text}</span>
        </div>
      ))}
    </pre>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className={s.field}>
      <dt className={s.fieldLabel}>{label}</dt>
      <dd className={s.fieldValue}>{children}</dd>
    </div>
  );
}

/** The vulnerable package (design: FindingDetail, Dependency · SCA). */
export function DependencyPanel({
  id,
  file,
  dependency: d,
}: {
  id: string;
  file: string;
  dependency: NonNullable<Finding["location"]["dependency"]>;
}) {
  return (
    <dl className={cx(s.fields, s.fields3)}>
      <Field label="Package">
        <span className={s.mono}>{d.package}</span>
      </Field>
      <Field label="Installed → fixed">
        <span className={s.versions}>
          <span className={s.mono}>{d.installed_version}</span>→
          {d.fixed_version ? (
            <span className={cx(s.mono, s.fixed)}>{d.fixed_version}</span>
          ) : (
            <span>No fixed version yet</span>
          )}
        </span>
      </Field>
      <Field label="Ecosystem">{d.ecosystem}</Field>
      <Field label={id.startsWith("CVE-") ? "CVE" : "Advisory"}>
        <span className={s.mono}>{id}</span>
      </Field>
      <Field label="Manifest">
        <span className={s.mono}>{file.split("/").at(-1)}</span>
      </Field>
      <Field label="Path">
        <span className={s.mono}>
          <bdi>{file}</bdi>
        </span>
      </Field>
    </dl>
  );
}

/** Always the same: whisker keeps no part of a secret (SEC-42). */
const MASK = "•".repeat(16);

/** Where a secret is, never what it is (design: FindingDetail, Secret). */
export function SecretPanel({ place, type }: { place: string; type: string }) {
  return (
    <>
      <dl className={cx(s.fields, s.fields2)}>
        <Field label="File">
          <span className={s.mono}>
            <bdi>{place}</bdi>
          </span>
        </Field>
        <Field label="Secret type">{type}</Field>
        <Field label="Match">
          <span className={s.mask}>
            <span aria-hidden="true">{MASK}</span>
            <SrOnly>Hidden</SrOnly>
          </span>
        </Field>
      </dl>
      <Notice tone="info" icon="lock">
        Stored redacted. The full value is never kept.
      </Notice>
    </>
  );
}

const COPIED_MS = 2000;

/** Copies the file path (design: FindingDetail, Location · code). */
export function CopyPathButton({ path }: { path: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  useEffect(() => {
    if (state === "idle") return;
    const t = setTimeout(() => setState("idle"), COPIED_MS);
    return () => clearTimeout(t);
  }, [state]);
  const copy = () => {
    // The Clipboard API exists only in secure contexts (HTTPS or localhost).
    if (!("clipboard" in navigator)) {
      setState("failed");
      return;
    }
    navigator.clipboard.writeText(path).then(
      () => setState("copied"),
      () => setState("failed"),
    );
  };
  return (
    <button type="button" className={s.copy} onClick={copy}>
      <Icon name={state === "copied" ? "check" : "copy"} size={14} />
      <span aria-live="polite">
        {state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : "Copy path"}
      </span>
    </button>
  );
}
