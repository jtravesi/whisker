// The Triage and History panels of a finding's page (design: FindingDetail).
// Behaviour: docs/specs.md, F-012. Comments are text people wrote: rendered
// as text, never as HTML (SEC-16).

import { useId, useState, type FormEvent } from "react";

import { Button, cx, Notice, SrOnly } from "../../components/ui.tsx";
import { memberName } from "../projects/format.ts";
import { Avatar } from "../projects/parts.tsx";
import p from "../projects/projects.module.css";
import { formatCount } from "../scans/format.ts";
import { useTriage } from "./api.ts";
import s from "./findings.module.css";
import {
  COMMENT_COUNTER_FROM,
  COMMENT_MAX,
  formatWhen,
  STATUS_LABELS,
  TEXT_LABELS,
  type HistoryEntry,
  type VulnerabilityDetail,
  type VulnerabilityStatus,
} from "./format.ts";
import { StatusChip } from "./parts.tsx";

const STATUSES = Object.keys(STATUS_LABELS) as VulnerabilityStatus[];

/** Status and comment: a form, or read-only values for who cannot triage. */
export function TriagePanel({
  projectId,
  vulnerability: f,
  canTriage,
}: {
  projectId: string;
  vulnerability: VulnerabilityDetail;
  canTriage: boolean;
}) {
  return (
    <section className={s.section} aria-labelledby="finding-triage">
      <h3 id="finding-triage" className={s.sectionTitle}>
        Triage
      </h3>
      <TriageForm key={f.id} projectId={projectId} vulnerability={f} canTriage={canTriage} />
    </section>
  );
}

function TriageValues({ vulnerability: f }: { vulnerability: VulnerabilityDetail }) {
  const c = f.status_comment;
  return (
    <>
      <div className={s.triageStatus}>
        <span className={s.triageLabel}>Status</span>
        <StatusChip status={f.status} />
      </div>
      {c && (
        <div className={s.triageComment}>
          <span className={s.triageNote}>Latest comment · shown in reports</span>
          <p className={s.commentText}>“{c.text}”</p>
          <span className={s.triageNote}>
            {memberName(c.user)} · <When at={c.at} />
          </span>
        </div>
      )}
    </>
  );
}

function TriageForm({
  projectId,
  vulnerability: f,
  canTriage,
}: {
  projectId: string;
  vulnerability: VulnerabilityDetail;
  canTriage: boolean;
}) {
  const id = useId();
  const triage = useTriage(projectId, f.id);
  // What the user chose, and the status it had when they started.
  const [choice, setChoice] = useState<VulnerabilityStatus | null>(null);
  const [seen, setSeen] = useState<VulnerabilityStatus | null>(null);
  const [comment, setComment] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  // The last change got no clear answer: a new status may be the user's own.
  const [unsure, setUnsure] = useState(false);

  // A scan or another person changed the status meanwhile: what was chosen no
  // longer counts, what was written stays.
  const moved = !saving && !unsure && seen !== null && seen !== f.status;
  const status = choice !== null && seen === f.status ? choice : f.status;
  const length = [...comment].length;

  const choose = (next: VulnerabilityStatus) => {
    setChoice(next);
    setSeen(f.status);
    setUnsure(false);
    setError("");
    setSaved(false);
  };
  const write = (text: string) => {
    setComment(text);
    setSeen((x) => x ?? f.status);
    setError("");
    setSaved(false);
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (saving) return;
    const text = comment.replaceAll("\0", "").trim();
    setSaved(false);
    if (status === f.status && !text) {
      setError("Choose another status or write a comment.");
      return;
    }
    setError("");
    setUnsure(false);
    setSaving(true);
    const result = await triage({
      seen_status: f.status,
      status,
      ...(text && { comment: text }),
    });
    setSaving(false);
    if (result === "saved" || result === "stale") {
      setChoice(null);
      setSeen(null);
      setComment("");
      setSaved(result === "saved");
      if (result === "stale") setError("Saved, but the page could not be updated. Reload it.");
    } else if (result === "failed") {
      setError("The change could not be saved. Try again.");
    } else if (result === "unknown") {
      setUnsure(true);
    }
  };

  if (!canTriage) {
    return (
      <>
        <TriageValues vulnerability={f} />
        {comment.trim() && (
          <>
            <Notice tone="warning" icon="alert">
              You can no longer triage this finding. Your comment is still here so you can copy it.
            </Notice>
            <textarea
              aria-label="Your comment"
              rows={3}
              className={p.textarea}
              readOnly
              value={comment}
            />
          </>
        )}
      </>
    );
  }

  return (
    <form className={s.triageForm} aria-label="Triage" onSubmit={(e) => void submit(e)}>
      {moved && (
        <Notice tone="warning" icon="alert">
          The status changed to {STATUS_LABELS[f.status]} while you were on this page. Your change
          was not saved{comment.trim() && ", and your comment is still here"}: check it and save
          again.
        </Notice>
      )}
      <fieldset className={s.statusOptions} disabled={saving}>
        <legend className={s.statusLegend}>Status</legend>
        {STATUSES.map((x) => (
          <label key={x} className={cx(s.statusOption, x === status && s.statusOptionOn)}>
            <input
              type="radio"
              name={`${id}-status`}
              checked={x === status}
              onChange={() => choose(x)}
            />
            {STATUS_LABELS[x]}
          </label>
        ))}
      </fieldset>
      <label className={p.field}>
        <span id={`${id}-comment`}>Comment · optional, shown in reports</span>
        <textarea
          aria-labelledby={`${id}-comment`}
          rows={3}
          maxLength={COMMENT_MAX}
          className={p.textarea}
          readOnly={saving}
          value={comment}
          onChange={(e) => write(e.target.value)}
        />
        {length >= COMMENT_COUNTER_FROM && (
          <span aria-live="polite" className={p.counter}>
            {formatCount(length)} / {formatCount(COMMENT_MAX)}
          </span>
        )}
      </label>
      {unsure && (
        <Notice tone="error" icon="alert">
          whisker did not confirm the change. Check the status and the history before you save
          again.
        </Notice>
      )}
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      <Button type="submit" full disabled={saving}>
        Save
      </Button>
      <SrOnly>
        <span role="status">{saved && "Saved."}</span>
      </SrOnly>
    </form>
  );
}

/** What happened to it, newest first (design: FindingDetail, History). */
export function History({ vulnerability: f }: { vulnerability: VulnerabilityDetail }) {
  const shown = f.history.length;
  return (
    <section className={s.section} aria-labelledby="finding-history">
      <h3 id="finding-history" className={s.sectionTitle}>
        History
      </h3>
      <ul className={s.history}>
        {f.history.map((h, i) => (
          // Entries are only added at the start: their place from the end is stable.
          <li key={f.history_total - i} className={s.historyItem}>
            {h.user ? (
              <Avatar user={h.user} size={26} />
            ) : (
              <span aria-hidden="true" className={p.avatar} style={{ width: 26, height: 26 }}>
                W
              </span>
            )}
            <div className={s.historyBody}>
              <span className={s.historyText}>
                <strong>{h.user ? memberName(h.user) : "whisker"}</strong> {historyText(h)}
              </span>
              <span className={s.historyWhen}>
                <When at={h.at} />
              </span>
              {h.from_cvss && h.to_cvss && (
                <span className={cx(s.vector, s.vectorOther)}>
                  {h.from_cvss.vector} → {h.to_cvss.vector}
                </span>
              )}
              {(h.comment ?? h.justification) && (
                <p className={s.historyComment}>“{h.comment ?? h.justification}”</p>
              )}
            </div>
          </li>
        ))}
      </ul>
      {shown < f.history_total && (
        <span className={s.descriptionNote}>
          Showing the newest {formatCount(shown)} of {formatCount(f.history_total)}.
        </span>
      )}
    </section>
  );
}

function historyText(h: HistoryEntry): string {
  const scan = h.scan ? ` in scan #${h.scan.number}` : "";
  switch (h.kind) {
    case "found":
      return `found${scan}`;
    case "comment":
      return "added a comment";
    case "edited":
      return `edited ${h.text_field ? TEXT_LABELS[h.text_field] : "a text"}`;
    case "restored":
      return `restored the original ${h.text_field ? TEXT_LABELS[h.text_field] : "text"}`;
    case "status":
      return h.from_status && h.to_status
        ? `changed status ${STATUS_LABELS[h.from_status]} → ${STATUS_LABELS[h.to_status]}${scan}`
        : `changed status${scan}`;
    case "score_adjusted":
      return `adjusted ${scoreChange(h)}`;
    case "score_restored":
      return `restored the original ${scoreChange(h)}`;
    case "score_ended":
      return `ended the adjusted ${scoreChange(h)}${scan}, which found a new CVE or advisory`;
  }
}

/** "CVSS 4.0 9.3 → 5.1" of a history entry. */
function scoreChange({ cvss_version, from_cvss, to_cvss }: HistoryEntry): string {
  const name = cvss_version ? `CVSS ${cvss_version}` : "CVSS";
  return from_cvss && to_cvss
    ? `${name} ${from_cvss.score.toFixed(1)} → ${to_cvss.score.toFixed(1)}`
    : name;
}

function When({ at }: { at: string }) {
  return (
    <time dateTime={at} title={new Date(at).toLocaleString()}>
      {formatWhen(at)}
    </time>
  );
}
