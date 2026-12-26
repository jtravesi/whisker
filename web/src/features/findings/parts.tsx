import { useEffect, useId, useState, type ReactNode } from "react";
import { Link } from "react-router";

import { Icon } from "../../components/icons.tsx";
import { Chip, cx, Notice, SrOnly } from "../../components/ui.tsx";
import s from "./findings.module.css";
import {
  COUNTED,
  foundAsLabel,
  foundAsValue,
  formatScore,
  scores,
  SEVERITY_LABELS,
  snippetLines,
  STATUS_LABELS,
  type Advisory,
  type FindingLocation,
  type FoundAs,
  type SeverityCounts as Counts,
  type ShownScore,
  type OpenFindings,
  type Severity,
  type VulnerabilityStatus,
} from "./format.ts";
import type { CvssVersion } from "../projects/format.ts";
import { formatCount } from "../scans/format.ts";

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

/** Who found something: nobody signed in, or test users (design: GrayBoxExtras). */
export function FoundAsChips({ list, column = false }: { list: FoundAs[]; column?: boolean }) {
  return (
    <span className={cx(s.foundAsChips, column && s.foundAsColumn)}>
      {list.map((x) => (
        <Chip key={foundAsValue(x)} tone="neutral" icon={x.signed_in ? "user" : "globe"}>
          <span className={s.foundAsName} title={foundAsLabel(x)}>
            {foundAsLabel(x)}
          </span>
        </Chip>
      ))}
    </span>
  );
}

const STATUS_CLASSES: Record<VulnerabilityStatus, string | undefined> = {
  open: s.statusOpen,
  confirmed: s.statusConfirmed,
  "false-positive": s.statusFalsePositive,
  "accepted-risk": s.statusAcceptedRisk,
  fixed: s.statusFixed,
};

/** Status chip (designs: Findings, FindingDetail, Main). Only open and confirmed have an icon, as designed. */
export function StatusChip({ status }: { status: VulnerabilityStatus }) {
  return (
    <span className={cx(s.status, STATUS_CLASSES[status])}>
      {status === "open" && <Icon name="info" size={13} />}
      {status === "confirmed" && <Icon name="check" size={13} />}
      {STATUS_LABELS[status]}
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

/** "adj." next to a score someone changed (design: Findings, CVSS column). */
export function AdjustedTag({ score }: { score: ShownScore }) {
  if (!score.adjusted) return null;
  return (
    <span className={s.adjusted} title="Adjusted by an analyst, original kept">
      adj.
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

const CARD_CLASS: Record<Severity, string | undefined> = {
  critical: s.cardCritical,
  high: s.cardHigh,
  medium: s.cardMedium,
  low: s.cardLow,
  none: s.cardNone,
};

/** How many vulnerabilities each severity has (designs: Findings, Dashboard). */
export function SeveritySummary({
  counts,
  label = "Vulnerabilities by severity",
  to,
}: {
  counts: Counts;
  label?: string;
  /** Makes each card a link to the list of what it counts. */
  to?: (severity: Severity) => string;
}) {
  return (
    <dl className={s.summary} aria-label={label}>
      {(Object.keys(SEVERITY_LABELS) as Severity[]).map((key) => (
        <div key={key} className={cx(s.summaryCard, CARD_CLASS[key])}>
          <dt className={s.summaryLabel}>{SEVERITY_LABELS[key]}</dt>
          <dd className={s.summaryCount}>
            {to ? (
              <Link
                to={to(key)}
                className={s.summaryLink}
                aria-label={`${SEVERITY_LABELS[key]}: ${formatCount(counts[key])}`}
              >
                {formatCount(counts[key])}
              </Link>
            ) : (
              formatCount(counts[key])
            )}
          </dd>
        </div>
      ))}
    </dl>
  );
}

/**
 * The code of a finding with line numbers: the lines that the tool matched,
 * highlighted, and those around them. Plain text only (SEC-16).
 */
export function CodePanel({ location }: { location: FindingLocation }) {
  const lines = snippetLines(location);
  if (lines.length === 0) {
    return <p className={s.noCode}>The tool reported no code for this finding.</p>;
  }
  return (
    <pre className={s.code}>
      {lines.map(({ n, text, hit, hidden }) => (
        <div key={n} className={cx(s.codeLine, hit && s.codeHit)}>
          <span aria-hidden="true" className={s.lineNo}>
            {n}
          </span>
          {hidden ? (
            <span className={cx(s.lineText, s.lineHidden)}>Hidden: this line has a secret</span>
          ) : (
            <span className={s.lineText}>{text}</span>
          )}
        </div>
      ))}
    </pre>
  );
}

const stepNames = { source: "Source", step: "Step", sink: "Sink" };

/**
 * How the value gets from the request to the flaw (design: FindingDetail,
 * Location · code). Plain text only (SEC-16).
 */
export function DataFlow({ flow }: { flow: NonNullable<FindingLocation["data_flow"]> }) {
  const title = useId();
  return (
    <div className={s.flow}>
      <h4 id={title} className={s.flowTitle}>
        Data flow
      </h4>
      <ol aria-labelledby={title} className={s.flowSteps}>
        {flow.steps.map((x, i) => (
          <li key={i} className={s.flowStep}>
            <span className={s.flowKind}>{stepNames[x.kind]}</span>
            <span className={s.flowPlace}>
              {x.hidden ? (
                <span className={s.flowHidden}>Hidden: this line has a secret</span>
              ) : (
                <span className={s.flowCode}>{x.code}</span>
              )}
              <span className={s.flowFile}>
                <bdi>{x.file}</bdi>:{x.line}
              </span>
            </span>
          </li>
        ))}
      </ol>
    </div>
  );
}

function Field({
  label,
  wide = false,
  children,
}: {
  label: string;
  wide?: boolean;
  children: ReactNode;
}) {
  return (
    <div className={cx(s.field, wide && s.fieldWide)}>
      <dt className={s.fieldLabel}>{label}</dt>
      <dd className={s.fieldValue}>{children}</dd>
    </div>
  );
}

function FixedVersion({ version }: { version: string | undefined }) {
  return version ? (
    <span className={cx(s.mono, s.fixed)}>{version}</span>
  ) : (
    <span>No fixed version yet</span>
  );
}

/**
 * The vulnerable package and its CVEs or advisories, highest score first
 * (design: FindingDetail, Dependency · SCA). Several are listed each with
 * its score and fixed version.
 */
export function DependencyPanel({
  file,
  dependency: d,
  advisories,
  version,
}: {
  file: string;
  dependency: NonNullable<FindingLocation["dependency"]>;
  advisories: Advisory[];
  version: CvssVersion;
}) {
  const cve = advisories.every((x) => x.id.startsWith("CVE-"));
  const only = advisories.length === 1 ? advisories[0] : undefined;
  return (
    <dl className={cx(s.fields, s.fields3)}>
      <Field label="Package">
        <span className={s.mono}>{d.package}</span>
      </Field>
      {only ? (
        <Field label="Installed → fixed">
          <span className={s.versions}>
            <span className={s.mono}>{d.installed_version}</span>→
            <FixedVersion version={only.fixed_version} />
          </span>
        </Field>
      ) : (
        <Field label="Installed">
          <span className={s.mono}>{d.installed_version}</span>
        </Field>
      )}
      <Field label="Ecosystem">{d.ecosystem}</Field>
      {only && (
        <Field label={cve ? "CVE" : "Advisory"}>
          <span className={s.mono}>{only.id}</span>
        </Field>
      )}
      <Field label="Manifest">
        <span className={s.mono}>{file.split("/").at(-1)}</span>
      </Field>
      <Field label="Path">
        <span className={s.mono}>
          <bdi>{file}</bdi>
        </span>
      </Field>
      {!only && (
        <Field label={`${cve ? "CVEs" : "Advisories"} · ${advisories.length}`} wide>
          <ul className={s.advisories}>
            {advisories.map((x) => {
              const { shown } = scores(x, version);
              return (
                <li key={x.id} className={s.versions}>
                  <span className={s.mono}>{x.id}</span>
                  <span className={s.score}>{formatScore(shown.score)}</span>
                  <EstimatedTag score={shown} />→
                  <FixedVersion version={x.fixed_version} />
                </li>
              );
            })}
          </ul>
        </Field>
      )}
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

/** Copies a text (designs: FindingDetail, Copy path, and FindingHttp, Copy list). */
export function CopyButton({
  label,
  text,
  disabled = false,
}: {
  label: string;
  text: string;
  disabled?: boolean;
}) {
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
    navigator.clipboard.writeText(text).then(
      () => setState("copied"),
      () => setState("failed"),
    );
  };
  return (
    <button type="button" className={s.copy} disabled={disabled} onClick={copy}>
      <Icon name={state === "copied" ? "check" : "copy"} size={14} />
      <span aria-live="polite">
        {state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : label}
      </span>
    </button>
  );
}
