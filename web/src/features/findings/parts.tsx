import { useEffect, useState } from "react";

import { Icon } from "../../components/icons.tsx";
import { cx, SrOnly } from "../../components/ui.tsx";
import s from "./findings.module.css";
import {
  COUNTED,
  SEVERITY_LABELS,
  snippetLines,
  type Finding,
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
  if (lines.length === 0) {
    return <p className={s.noCode}>The tool reported no code for this finding.</p>;
  }
  return (
    <pre className={s.code}>
      {lines.map(({ n, text }) => (
        <div
          key={n}
          className={cx(
            s.codeLine,
            n >= location.start_line && n <= location.end_line && s.codeHit,
          )}
        >
          <span aria-hidden="true" className={s.lineNo}>
            {n}
          </span>
          <span className={s.lineText}>{text}</span>
        </div>
      ))}
    </pre>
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
