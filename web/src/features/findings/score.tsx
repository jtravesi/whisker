// The scores of a finding's page (design: FindingDetail, CVSS card and Score;
// FindingDialogs, CVSS editor). Behaviour: docs/specs.md, F-013. The API
// calculates every score.

import { useId, useState, type FormEvent } from "react";
import { Link } from "react-router";

import { Dialog } from "../../components/Dialog.tsx";
import { Button, cx, Notice } from "../../components/ui.tsx";
import { memberName, type CvssVersion, type Project } from "../projects/format.ts";
import p from "../projects/projects.module.css";
import { formatCount } from "../scans/format.ts";
import { useAdjustScore, useVectorScore } from "./api.ts";
import { buildVector, changedMetrics, METRICS, parseVector } from "./cvss.ts";
import s from "./findings.module.css";
import {
  COMMENT_COUNTER_FROM,
  COMMENT_MAX,
  formatScore,
  formatWhen,
  rating,
  scores,
  SEVERITY_LABELS,
  type VulnerabilityDetail,
} from "./format.ts";
import { AdjustedTag, EstimatedTag, SeverityChip } from "./parts.tsx";

const UNSURE =
  "whisker did not confirm the change. Check the score and the history before you save again.";
const STALE = "Saved, but the page could not be updated. Reload it.";

/** The vector of a version, its adjustment, if any, and what it was before. */
function versionOf(f: VulnerabilityDetail, version: CvssVersion) {
  const key = version === "3.1" ? "v3_1" : "v4_0";
  const adjustment = f.adjustments[key];
  return { now: f.cvss[key], adjustment, original: adjustment?.original ?? f.cvss[key] };
}

const scoreText = (score: number) => `${formatScore(score)} ${SEVERITY_LABELS[rating(score)]}`;

/** Both CVSS versions; the project's version is shown first. */
export function CvssCard({
  vulnerability: f,
  project,
  canAdjust,
}: {
  vulnerability: VulnerabilityDetail;
  project: Project;
  canAdjust: boolean;
}) {
  const { shown, other } = scores(f, project.cvss_version);
  const { adjustment } = versionOf(f, shown.version);
  // The version and the vector the dialog was opened with.
  const [restoring, setRestoring] = useState<{ version: CvssVersion; seen: string } | null>(null);
  const [error, setError] = useState("");
  return (
    <section className={s.card} aria-label="CVSS">
      <span className={s.cardLabel}>CVSS · shown version {shown.version}</span>
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      <div className={s.cardBody}>
        <div className={s.scoreRow}>
          <span className={s.bigScore}>{formatScore(shown.score)}</span>
          <div className={s.scoreVersion}>
            <span className={s.versionLabel}>CVSS {shown.version}</span>
            <SeverityChip severity={rating(shown.score)} />
          </div>
          {shown.estimated && (
            <span className={s.estimatedFrom}>
              {shown.version} estimated from {shown.basis}
            </span>
          )}
          {adjustment && (
            <span className={s.adjustedFrom}>
              Adjusted · original {formatScore(adjustment.original.score)}
            </span>
          )}
        </div>
        <span className={s.vector}>{shown.vector}</span>
        {adjustment && (
          <span className={s.descriptionNote}>
            Adjusted by {memberName(adjustment.user)} ·{" "}
            <time dateTime={adjustment.at} title={new Date(adjustment.at).toLocaleString()}>
              {formatWhen(adjustment.at)}
            </time>
            {canAdjust && (
              <>
                {" · "}
                <button
                  type="button"
                  className={s.restore}
                  aria-label="Restore original score"
                  onClick={() => {
                    setError("");
                    setRestoring({ version: shown.version, seen: shown.vector });
                  }}
                >
                  Restore original
                </button>
              </>
            )}
          </span>
        )}
        <span className={s.otherScore}>
          CVSS {other.version} <strong>{formatScore(other.score)}</strong>
          {(other.estimated || other.adjusted) && " "}
          <EstimatedTag score={other} />
          <AdjustedTag score={other} />
        </span>
        <span className={`${s.vector} ${s.vectorOther}`}>{other.vector}</span>
      </div>
      {restoring && canAdjust && (
        <RestoreDialog
          projectId={project.id}
          vulnerability={f}
          {...restoring}
          onRestored={(stale) => {
            setRestoring(null);
            if (stale) setError(STALE);
          }}
          onClose={() => setRestoring(null)}
        />
      )}
    </section>
  );
}

function RestoreDialog({
  projectId,
  vulnerability: f,
  version,
  seen,
  onRestored,
  onClose,
}: {
  projectId: string;
  vulnerability: VulnerabilityDetail;
  version: CvssVersion;
  seen: string;
  onRestored: (stale: boolean) => void;
  onClose: () => void;
}) {
  const save = useAdjustScore(projectId, f.id);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [refused, setRefused] = useState(false);
  // Kept while the dialog closes: by then there is no adjustment.
  const [text] = useState(() => {
    const { adjustment, original } = versionOf(f, version);
    const who = adjustment ? `${memberName(adjustment.user)}'s adjustment` : "The adjustment";
    return `${who} is replaced by the original score, ${scoreText(original.score)}.`;
  });
  const restore = async () => {
    setSaving(true);
    setError("");
    const result = await save({ cvss_version: version, seen_vector: seen, vector: null });
    setSaving(false);
    if (result === "saved" || result === "stale") onRestored(result === "stale");
    else if (result === "changed") {
      setRefused(true);
      setError("The score has changed meanwhile. Close this and check it.");
    } else if (result === "unknown") setError(UNSURE);
    else setError("The score could not be restored. Try again.");
  };
  return (
    <Dialog open title="Restore the original score?" width={440} busy={saving} onClose={onClose}>
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      <p className={p.dialogText}>{text} The adjustment stays in the history.</p>
      <div className={p.buttons}>
        <Button variant="secondary" disabled={saving} onClick={onClose}>
          Cancel
        </Button>
        <Button icon="undo" disabled={saving || refused} onClick={() => void restore()}>
          Restore original
        </Button>
      </div>
    </Dialog>
  );
}

/** Both scores and, for who can triage, the editor of the shown one. */
export function ScorePanel({
  project,
  vulnerability: f,
  canAdjust,
}: {
  project: Project;
  vulnerability: VulnerabilityDetail;
  canAdjust: boolean;
}) {
  const { shown, other } = scores(f, project.cvss_version);
  const [adjusting, setAdjusting] = useState(false);
  const [error, setError] = useState("");
  return (
    <section className={s.section} aria-labelledby="finding-score">
      <h3 id="finding-score" className={s.sectionTitle}>
        Score
      </h3>
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      <div className={s.panelScores}>
        {[shown, other].map((x) => (
          <div key={x.version} className={s.panelScore}>
            <span className={s.panelVersion}>CVSS {x.version}</span>
            <strong>{formatScore(x.score)}</strong>
            <SeverityChip severity={rating(x.score)} />
          </div>
        ))}
      </div>
      <span className={s.descriptionNote}>
        The project shows CVSS {shown.version}. Change it in{" "}
        <Link to={`/projects/${project.name}/settings`}>Settings</Link>.
      </span>
      {canAdjust && (
        <Button
          variant="secondary"
          icon="edit"
          full
          className={s.adjust}
          onClick={() => {
            setError("");
            setAdjusting(true);
          }}
        >
          Adjust vector…
        </Button>
      )}
      {adjusting && (
        <AdjustDialog
          project={project}
          vulnerability={f}
          canAdjust={canAdjust}
          onSaved={(stale) => {
            setAdjusting(false);
            if (stale) setError(STALE);
          }}
          onClose={() => setAdjusting(false)}
        />
      )}
    </section>
  );
}

function AdjustDialog({
  project,
  vulnerability: f,
  canAdjust,
  onSaved,
  onClose,
}: {
  project: Project;
  vulnerability: VulnerabilityDetail;
  /** False when the user loses access while the dialog is open. */
  canAdjust: boolean;
  onSaved: (stale: boolean) => void;
  onClose: () => void;
}) {
  const id = useId();
  const save = useAdjustScore(project.id, f.id);
  const [version] = useState(project.cvss_version);
  const { now, original } = versionOf(f, version);
  // The vector the user started from. The form keeps what they chose.
  const [seen] = useState(now.vector);
  // The one sent without a clear answer: if it is the current one, the change
  // was the user's own.
  const [sent, setSent] = useState<string | null>(null);
  const [values, setValues] = useState(() => parseVector(now.vector));
  const [justification, setJustification] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [missing, setMissing] = useState(false);
  const [unsure, setUnsure] = useState(false);
  const [refused, setRefused] = useState(false);

  const vector = buildVector(version, values);
  const score = useVectorScore(vector);
  const versionMoved = project.cvss_version !== version;
  const moved = !saving && now.vector !== seen && now.vector !== sent;
  const locked = !canAdjust || versionMoved;
  const length = [...justification].length;

  const touched = () => {
    setError("");
    setUnsure(false);
    setRefused(false);
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (saving || locked) return;
    const text = justification.replaceAll("\0", "").trim();
    touched();
    setMissing(!text);
    if (!vector) {
      setError("Choose a value for every metric.");
      return;
    }
    if (vector === now.vector) {
      setError("This is the vector it already has. Change a metric to save an adjustment.");
      return;
    }
    if (vector === original.vector) {
      setError("This is the original vector. Close this and use Restore original.");
      return;
    }
    if (!text) return;
    setSaving(true);
    const result = await save({
      cvss_version: version,
      // If it is not what they started from, a notice next to Save says so.
      seen_vector: now.vector,
      vector,
      justification: text,
    });
    setSaving(false);
    if (result === "saved" || result === "stale") onSaved(result === "stale");
    else if (result === "changed") setRefused(true);
    else if (result === "unknown") {
      setSent(vector);
      setUnsure(true);
    } else if (result === "failed") setError("The adjustment could not be saved. Try again.");
  };

  return (
    <Dialog
      open
      title={`Adjust CVSS ${version} vector`}
      width={720}
      busy={saving}
      onClose={onClose}
    >
      <form className={s.editor} noValidate onSubmit={(e) => void submit(e)}>
        <span className={s.editorNote}>
          Original: {scoreText(original.score)} · {changedMetrics(original.vector, values)} The
          original stays in the history.
        </span>
        <div className={s.metrics}>
          {METRICS[version].map((m) => (
            <fieldset key={m.key} className={s.metric} disabled={saving || locked}>
              <legend className={s.metricName}>
                {m.name} <span className={s.metricKey}>{m.key}</span>
              </legend>
              <div className={s.metricValues}>
                {m.values.map(([value, name]) => (
                  <label
                    key={value}
                    className={cx(s.metricValue, values[m.key] === value && s.metricValueOn)}
                  >
                    <input
                      type="radio"
                      name={`${id}-${m.key}`}
                      checked={values[m.key] === value}
                      onChange={() => {
                        touched();
                        setValues((v) => ({ ...v, [m.key]: value }));
                      }}
                    />
                    {name}
                  </label>
                ))}
              </div>
            </fieldset>
          ))}
        </div>
        <div aria-live="polite" className={s.result}>
          <span className={s.resultVector}>{vector ?? "Choose a value for every metric."}</span>
          {score.data ? (
            <div className={s.resultScore}>
              <span className={s.resultNumber}>{formatScore(score.data.score)}</span>
              <SeverityChip severity={score.data.severity} />
            </div>
          ) : (
            vector &&
            !score.isError && <span className={s.descriptionNote}>Calculating the score…</span>
          )}
        </div>
        {score.isError && (
          <Notice tone="warning" icon="alert">
            The score could not be calculated. You can still save: whisker calculates it again.
          </Notice>
        )}
        <label className={p.field}>
          <span id={`${id}-why`}>Justification · required</span>
          <textarea
            aria-labelledby={`${id}-why`}
            aria-describedby={missing ? `${id}-missing` : undefined}
            aria-invalid={missing}
            required
            rows={3}
            maxLength={COMMENT_MAX}
            className={p.textarea}
            readOnly={saving || locked}
            value={justification}
            onChange={(e) => {
              touched();
              setMissing(false);
              setJustification(e.target.value);
            }}
          />
          {length >= COMMENT_COUNTER_FROM && (
            <span aria-live="polite" className={p.counter}>
              {formatCount(length)} / {formatCount(COMMENT_MAX)}
            </span>
          )}
        </label>
        {missing && (
          <div id={`${id}-missing`}>
            <Notice tone="error" icon="alert">
              Add a justification to save the adjustment.
            </Notice>
          </div>
        )}
        {!canAdjust ? (
          <Notice tone="warning" icon="alert">
            You can no longer adjust this score. Your justification is still here so you can copy
            it.
          </Notice>
        ) : versionMoved ? (
          <Notice tone="warning" icon="alert">
            The project now shows CVSS {project.cvss_version}, so this adjustment cannot be saved.
            Your justification is still here so you can copy it.
          </Notice>
        ) : (
          (moved || refused) && (
            <Notice tone="warning" icon="alert">
              {moved
                ? `The score changed to ${scoreText(now.score)} (${now.vector}) while this was open. Your adjustment was not saved: check it and save again.`
                : "Someone else changed the score, so your adjustment was not saved. Check it and save again."}
            </Notice>
          )
        )}
        {(error || unsure) && (
          <Notice tone="error" icon="alert">
            {error || UNSURE}
          </Notice>
        )}
        <div className={p.buttons}>
          <Button variant="secondary" disabled={saving} onClick={onClose}>
            {locked ? "Close" : "Cancel"}
          </Button>
          {!locked && (
            <Button type="submit" disabled={saving}>
              Save adjustment
            </Button>
          )}
        </div>
      </form>
    </Dialog>
  );
}
