// Notices and empty states that the two findings lists share (design: Findings).
import { Link } from "react-router";

import { Icon } from "../../components/icons.tsx";
import { Button, Notice } from "../../components/ui.tsx";
import p from "../projects/projects.module.css";
import {
  formatCount,
  listNames,
  startError,
  TOOLS,
  type Scan,
  type ScanJob,
} from "../scans/format.ts";
import s from "./findings.module.css";

const FAILURE_PHRASES: Record<NonNullable<ScanJob["fail_reason"]>, string> = {
  timeout: "timed out",
  out_of_memory: "ran out of memory",
  tool_error: "exited with an error",
  output_too_large: "produced too much output",
  target_unreachable: "could not reach the target",
  invalid_certificate: "found an invalid certificate",
  address_not_allowed: "found an address that is not approved",
  sign_in_failed: "could not sign in",
  session_lost: "lost its session",
};

/**
 * Why the selected scan, or the newest finished one when none is selected,
 * is incomplete (design: Findings, Failed scan with partial findings).
 */
export function OutcomeNotice({
  scan,
  base,
  earlier,
}: {
  scan: Scan;
  /** Path of its project. */
  base: string;
  /** Findings of earlier scans fill in for the tools that failed. */
  earlier?: boolean;
}) {
  const status = startError(scan);
  return (
    <>
      <EndNotice scan={scan} earlier={earlier ?? false} />
      {status !== null && (
        <Notice tone="warning" icon="alert">
          <strong>Scan #{scan.number} may have missed flaws.</strong> The start URL answered{" "}
          {status}. <Link to={`${base}/scans/${scan.id}`}>Scan details</Link>
        </Notice>
      )}
    </>
  );
}

function EndNotice({ scan, earlier }: { scan: Scan; earlier: boolean }) {
  const rest = earlier
    ? "Findings of the tools that did not finish are from earlier scans."
    : "Showing findings from the tools that finished.";
  if (scan.status === "failed" && scan.fail_reason === "upload_rejected") {
    return (
      <Notice tone="warning" icon="alert">
        <strong>Scan #{scan.number} failed: the upload was rejected.</strong> No tool ran.
        {earlier && " Showing findings from earlier scans."}
      </Notice>
    );
  }
  // The time limit and a lost session keep what was found until then.
  const partial = scan.jobs
    .filter((j) => j.partial)
    .map(
      (j) =>
        `${TOOLS[j.tool].label} ${j.fail_reason === "session_lost" ? FAILURE_PHRASES.session_lost : "reached the time limit"}`,
    );
  if (partial.length > 0) {
    return (
      <Notice tone="warning" icon="alert">
        <strong>Scan #{scan.number} has partial results.</strong> {listNames(partial)}. The findings
        until then are kept.
      </Notice>
    );
  }
  if (scan.status === "failed") {
    const failures = scan.jobs
      .filter((j) => j.status === "failed")
      .map(
        (j) =>
          `${TOOLS[j.tool].label} ${j.fail_reason ? FAILURE_PHRASES[j.fail_reason] : "failed"}`,
      );
    return (
      <Notice tone="warning" icon="alert">
        <strong>
          Scan #{scan.number} failed{failures.length ? `: ${listNames(failures)}` : ""}.
        </strong>{" "}
        {rest}
      </Notice>
    );
  }
  if (scan.status === "cancelled") {
    return (
      <Notice tone="info" icon="ban">
        <strong>Scan #{scan.number} was cancelled.</strong> {rest}
      </Notice>
    );
  }
  return null;
}

/** A running or queued scan (design: Findings, Scan still running). */
export function ActiveNotice({
  scan,
  base,
  showing,
  first = false,
}: {
  scan: Scan;
  base: string;
  showing?: Scan | null;
  first?: boolean;
}) {
  const state = scan.status === "queued" ? "queued" : "running";
  return (
    <Notice tone="info" icon="clock">
      Scan #{scan.number} is {state}. {showing ? `Showing scan #${showing.number}. ` : ""}
      {first ? "Its findings appear here when it finishes. " : ""}
      <Link to={`${base}/scans/${scan.id}`}>View progress</Link>
    </Notice>
  );
}

/** Design: Findings, No filter matches. */
export function NoMatch({ onClear }: { onClear: () => void }) {
  return (
    <div className={p.empty}>
      <span className={p.emptyIcon}>
        <Icon name="search" size={20} />
      </span>
      <span className={p.emptyTitle}>No vulnerabilities match these filters</span>
      <span className={p.emptyText}>Try fewer filters, or include other triage statuses.</span>
      <Button variant="secondary" onClick={onClear}>
        Clear filters
      </Button>
    </div>
  );
}

/**
 * "Opengrep and Trivy scanned 4,180 files and found nothing. 31 files were
 * skipped." Trivy reports no file counts, so alone it only "found nothing".
 */
function nothingFound(scan: Scan): string | null {
  const done = scan.jobs.filter((j) => j.status === "done");
  if (done.length === 0) return null;
  const scanned = done.reduce((n, j) => n + (j.files?.scanned ?? 0), 0);
  const skipped = done.reduce((n, j) => n + (j.files?.skipped ?? 0), 0);
  const tools = listNames([...new Set(done.map((j) => TOOLS[j.tool].name))]);
  if (!done.some((j) => j.files)) return `${tools} found nothing.`;
  let text = `${tools} scanned ${formatCount(scanned)} ${scanned === 1 ? "file" : "files"} and found nothing.`;
  if (skipped > 0) {
    text += ` ${formatCount(skipped)} ${skipped === 1 ? "file was" : "files were"} skipped.`;
  }
  return text;
}

/** Done with no findings: the file count shows the scan worked (design: Findings). */
export function NoFindings({ scan, base }: { scan: Scan; base: string }) {
  const text = nothingFound(scan);
  return (
    <div className={p.empty}>
      <span className={p.emptyIcon}>
        <Icon name="check" size={20} />
      </span>
      <span className={p.emptyTitle}>No findings in scan #{scan.number}</span>
      {text && <span className={p.emptyText}>{text}</span>}
      <Link to={`${base}/scans/${scan.id}`} className={s.link}>
        Scan details
      </Link>
    </div>
  );
}
