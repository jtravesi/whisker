// The texts of a finding that reports show (design: FindingDetail, Report
// texts; FindingDialogs, Restore original text). Behaviour: docs/specs.md,
// F-012. Tools and people write them: rendered as text, never as HTML
// (SEC-16).

import { useId, useState, type FormEvent } from "react";

import { Dialog } from "../../components/Dialog.tsx";
import { Button, cx, Notice, ui } from "../../components/ui.tsx";
import { LANGUAGE_LABELS, memberName, type Project } from "../projects/format.ts";
import p from "../projects/projects.module.css";
import { formatCount, TOOLS } from "../scans/format.ts";
import { useSaveTexts } from "./api.ts";
import s from "./findings.module.css";
import {
  TEXT_FIELDS,
  TEXT_LABELS,
  TEXT_MAX,
  TITLE_MAX,
  type TextField,
  type VulnerabilityDetail,
} from "./format.ts";

/** A text being written, and the one it started from. */
interface Draft {
  text: string;
  from: string;
}
type Drafts = Partial<Record<TextField, Draft>>;

const UNSURE =
  "whisker did not confirm the change. Check the texts and the history before you save again.";

const STALE = "Saved, but the page could not be updated. Reload it.";

/** As the API stores it. A title is one line: pasted tabs and the like become spaces. */
function clean(field: TextField, text: string): string {
  return field === "title"
    ? text.replace(/[\p{Cc}\u2028\u2029]+/gu, " ").trim()
    : text.replaceAll("\0", "").replaceAll("\r\n", "\n").trim();
}

export function ReportTexts({
  project,
  vulnerability: f,
  canEdit,
}: {
  project: Project;
  vulnerability: VulnerabilityDetail;
  canEdit: boolean;
}) {
  const save = useSaveTexts(project.id, f.id);
  // Null: not editing. It is the version of the texts the user started from,
  // or was shown when a save was refused. It never follows a refetch: a change
  // by someone else has to be refused, not replaced.
  const [version, setVersion] = useState<number | null>(null);
  const [drafts, setDrafts] = useState<Drafts>({});
  const [conflict, setConflict] = useState(false);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  // The text to restore, and the version the dialog was opened with.
  const [restoring, setRestoring] = useState<{ field: TextField; version: number } | null>(null);
  const editing = version !== null;

  const start = () => {
    setVersion(f.texts.version);
    setDrafts({});
    setConflict(false);
    setError("");
  };
  const stop = () => {
    setVersion(null);
    setDrafts({});
    setConflict(false);
    setError("");
  };
  const write = (field: TextField, text: string) => {
    const from = drafts[field]?.from ?? f.texts[field].text;
    // Written back as it was, and still is: there is nothing to save.
    const same = text === from && from === f.texts[field].text;
    setDrafts((d) => ({ ...d, [field]: same ? undefined : { text, from } }));
    setError("");
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (saving || version === null) return;
    const texts: Partial<Record<TextField, string>> = {};
    for (const field of TEXT_FIELDS) {
      const draft = drafts[field];
      const text = draft && clean(field, draft.text);
      if (text !== undefined && text !== f.texts[field].text) texts[field] = text;
    }
    if (Object.keys(texts).length === 0) {
      stop();
      return;
    }
    if (texts.title === "") {
      setError("Write a title, or restore the original.");
      return;
    }
    setError("");
    setSaving(true);
    const { result, version: read } = await save(version, texts);
    setSaving(false);
    if (result === "saved") stop();
    else if (result === "stale") {
      stop();
      setError(STALE);
    } else if (result === "changed") {
      setVersion(read);
      setConflict(true);
    } else if (result === "unknown") setError(UNSURE);
    else setError("The texts could not be saved. Try again.");
  };

  const restored = (field: TextField) => {
    setRestoring(null);
    setDrafts((d) => ({ ...d, [field]: undefined }));
    // The user's own change: another one in between is still refused.
    setVersion((v) => (v === null ? null : v + 1));
  };

  const edited = (field: TextField, link = canEdit) => {
    const by = f.texts[field].edited_by;
    return (
      by && (
        <span className={s.descriptionNote}>
          Edited by {memberName(by)}
          {link && (
            <>
              {" · "}
              <button
                type="button"
                className={s.restore}
                aria-label={`Restore original: ${TEXT_LABELS[field]}`}
                onClick={() => setRestoring({ field, version: version ?? f.texts.version })}
              >
                Restore original
              </button>
            </>
          )}
        </span>
      )
    );
  };

  return (
    <section className={s.section} aria-labelledby="finding-texts">
      <div className={s.textsHead}>
        <h3 id="finding-texts" className={s.sectionTitle}>
          Report texts
        </h3>
        <div className={s.textsActions}>
          <span className={s.descriptionNote}>
            Report language: {LANGUAGE_LABELS[project.report_language]}
          </span>
          {canEdit && !editing && (
            <Button variant="secondary" icon="edit" className={s.textsEdit} onClick={start}>
              Edit texts
            </Button>
          )}
        </div>
      </div>
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      {editing ? (
        <form
          className={s.texts}
          aria-label="Report texts"
          noValidate
          onSubmit={(e) => void submit(e)}
        >
          {!canEdit && (
            <Notice tone="warning" icon="alert">
              You can no longer edit these texts. What you wrote is still here so you can copy it.
            </Notice>
          )}
          {canEdit && conflict && (
            <Notice tone="warning" icon="alert">
              Someone else changed the texts while you were editing, so yours were not saved. They
              are still here: check them and save again.
            </Notice>
          )}
          {TEXT_FIELDS.map((field) => {
            const draft = drafts[field];
            const now = f.texts[field];
            return (
              <div key={field} className={s.text}>
                <TextInput
                  field={field}
                  value={draft?.text ?? now.text}
                  readOnly={saving || !canEdit}
                  onChange={(text) => write(field, text)}
                />
                {conflict && draft && draft.from !== now.text && (
                  <div className={s.textNow}>
                    <span className={s.descriptionNote}>
                      Current {TEXT_LABELS[field].toLowerCase()}, which yours replaces
                    </span>
                    <p className={s.description}>{now.text || "Empty"}</p>
                  </div>
                )}
                {edited(field, canEdit && !saving)}
              </div>
            );
          })}
          <div className={s.textsActions}>
            {canEdit && (
              <Button type="submit" disabled={saving}>
                Save
              </Button>
            )}
            <Button variant="secondary" disabled={saving} onClick={stop}>
              {canEdit ? "Cancel" : "Close"}
            </Button>
          </div>
        </form>
      ) : (
        <div className={s.texts}>
          {TEXT_FIELDS.map((field) => (
            <div key={field} className={s.text}>
              <div className={s.textHead}>
                <h4 className={s.textLabel}>{TEXT_LABELS[field]}</h4>
                {edited(field)}
              </div>
              {f.texts[field].text ? (
                <p className={s.description}>{f.texts[field].text}</p>
              ) : (
                <p className={s.textEmpty}>Not written yet.</p>
              )}
            </div>
          ))}
        </div>
      )}
      {restoring && canEdit && (
        <RestoreDialog
          field={restoring.field}
          vulnerability={f}
          unsaved={drafts[restoring.field] !== undefined}
          save={() => save(restoring.version, { [restoring.field]: null })}
          onRestored={(stale) => {
            restored(restoring.field);
            if (stale) setError(STALE);
          }}
          onConflict={(read) => {
            if (!editing) return;
            setVersion(read);
            setConflict(true);
          }}
          onClose={() => setRestoring(null)}
        />
      )}
    </section>
  );
}

function TextInput({
  field,
  value,
  readOnly,
  onChange,
}: {
  field: TextField;
  value: string;
  readOnly: boolean;
  onChange: (text: string) => void;
}) {
  const id = useId();
  const max = field === "title" ? TITLE_MAX : TEXT_MAX;
  const length = [...value].length;
  const props = {
    "aria-labelledby": id,
    maxLength: max,
    readOnly,
    value,
  };
  return (
    <label className={cx(p.field, s.textField)}>
      <span id={id}>{TEXT_LABELS[field]}</span>
      {field === "title" ? (
        <input
          {...props}
          type="text"
          autoComplete="off"
          className={ui.input}
          onChange={(e) => onChange(e.target.value)}
        />
      ) : (
        <textarea
          {...props}
          rows={3}
          className={cx(p.textarea, s.textArea)}
          onChange={(e) => onChange(e.target.value)}
        />
      )}
      {length >= max * 0.9 && (
        <span aria-live="polite" className={p.counter}>
          {formatCount(length)} / {formatCount(max)}
        </span>
      )}
    </label>
  );
}

function RestoreDialog({
  field,
  vulnerability: f,
  unsaved,
  save,
  onRestored,
  onConflict,
  onClose,
}: {
  field: TextField;
  vulnerability: VulnerabilityDetail;
  unsaved: boolean;
  save: () => ReturnType<ReturnType<typeof useSaveTexts>>;
  onRestored: (stale: boolean) => void;
  onConflict: (version: number) => void;
  onClose: () => void;
}) {
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [refused, setRefused] = useState(false);
  const { original, edited_by: by } = f.texts[field];
  // Kept while the dialog closes: by then nobody has edited it.
  const [who] = useState(by ? `${memberName(by)}'s edit` : "The edit");
  const restore = async () => {
    setSaving(true);
    setError("");
    const { result, version } = await save();
    setSaving(false);
    if (result === "saved" || result === "stale") onRestored(result === "stale");
    else if (result === "changed") {
      onConflict(version);
      setRefused(true);
      setError("Someone else has changed the texts. Close this and check them.");
    } else if (result === "unknown") setError(UNSURE);
    else setError("The text could not be restored. Try again.");
  };
  return (
    <Dialog
      open
      title={`Restore the original ${TEXT_LABELS[field].toLowerCase()}?`}
      width={440}
      onClose={onClose}
    >
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      <p className={p.dialogText}>
        {original
          ? `${who} is replaced by the text from ${TOOLS[f.tool].name}.`
          : `${who} is removed: ${TOOLS[f.tool].name} gives no text here.`}{" "}
        The edit stays in the history.
        {unsaved && " What you have written here without saving is lost."}
      </p>
      <div className={p.buttons}>
        <Button variant="secondary" onClick={onClose}>
          Cancel
        </Button>
        <Button icon="undo" disabled={saving || refused} onClick={() => void restore()}>
          Restore original
        </Button>
      </div>
    </Dialog>
  );
}
