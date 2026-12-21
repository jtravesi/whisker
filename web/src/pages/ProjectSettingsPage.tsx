import { useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type FormEvent, type ReactNode } from "react";
import { useLocation, useNavigate } from "react-router";

import { api } from "../api/client.ts";
import { Icon } from "../components/icons.tsx";
import { Button, cx, Notice } from "../components/ui.tsx";
import { PROJECTS_KEY, useRefreshProjects } from "../features/projects/api.ts";
import { DescriptionField, NameField, SettingsFields } from "../features/projects/fields.tsx";
import {
  canManage,
  CVSS_LABELS,
  errorCode,
  errorText,
  formatDate,
  isArchived,
  LANGUAGE_LABELS,
  NAME_ERROR,
  NAME_PATTERN,
  type CvssVersion,
  type Project,
  type ReportLanguage,
} from "../features/projects/format.ts";
import { ProjectDialogs, type ProjectDialogState } from "../features/projects/ProjectDialogs.tsx";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import p from "../features/projects/projects.module.css";

/** Settings tab of a project (design: ProjectSettings). */
export function ProjectSettingsPage() {
  const { project, me } = useProjectContext();
  const navigate = useNavigate();
  const [dialog, setDialog] = useState<ProjectDialogState>(null);
  const manager = canManage(project, me);
  const archived = isArchived(project);

  if (!manager) {
    return (
      <div className={p.settingsGrid}>
        <ReadOnly project={project} note />
      </div>
    );
  }
  return (
    <div className={p.settingsGrid}>
      <div className={p.settingsMain}>
        {/* An archived project is read-only, for Managers too. */}
        {archived ? (
          <ReadOnly project={project} note={false} />
        ) : (
          <SettingsForm key={project.id} project={project} />
        )}
        <section aria-labelledby="danger-zone" className={p.danger}>
          <h2 id="danger-zone" className={p.dangerTitle}>
            <Icon name="alert" size={18} />
            Danger zone
          </h2>
          {archived ? (
            <>
              <DangerRow
                name="Restore project"
                text="Makes the project editable again. Members keep their roles."
                action={
                  <Button
                    variant="secondary"
                    icon="refresh"
                    onClick={() => setDialog({ kind: "restore" })}
                  >
                    Restore project
                  </Button>
                }
              />
              <DangerRow
                name="Delete project"
                text="Permanently removes members, uploaded code, scans, findings and reports. Audit log entries are kept."
                action={
                  <Button
                    variant="danger"
                    icon="cross"
                    onClick={() => setDialog({ kind: "delete" })}
                  >
                    Delete project
                  </Button>
                }
              />
            </>
          ) : (
            <>
              <DangerRow
                name="Archive project"
                text="The project becomes read-only: no edits, member changes, uploads or scans. Findings and reports stay viewable. You can restore it later."
                action={
                  <Button
                    variant="danger"
                    icon="lock"
                    onClick={() => setDialog({ kind: "archive" })}
                  >
                    Archive project
                  </Button>
                }
              />
              <p className={p.dangerNote}>
                <Icon name="info" size={14} />A project can be deleted only after it is archived.
              </p>
            </>
          )}
        </section>
      </div>
      <aside className={p.about}>
        <strong>About these settings</strong>
        <span>Report language sets the language of executive and technical reports.</span>
        <span>
          CVSS version shown decides which score appears in lists and reports. Both versions are
          always stored.
        </span>
      </aside>
      <ProjectDialogs
        project={project}
        state={dialog}
        onChange={setDialog}
        onDeleted={() => void navigate("/projects", { replace: true })}
      />
    </div>
  );
}

function DangerRow({ name, text, action }: { name: string; text: string; action: ReactNode }) {
  return (
    <div className={p.dangerRow}>
      <div className={p.dangerText}>
        <span className={p.dangerName}>{name}</span>
        <span className={p.dangerDesc}>{text}</span>
      </div>
      {action}
    </div>
  );
}

function SettingsForm({ project }: { project: Project }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const refresh = useRefreshProjects();
  const nameRef = useRef<HTMLInputElement>(null);
  // After a rename the page moves to the new URL and carries the notice along.
  const renamed = (useLocation().state as { saved?: boolean } | null)?.saved === true;
  const [name, setName] = useState(project.name);
  const [description, setDescription] = useState(project.description);
  const [language, setLanguage] = useState<ReportLanguage>(project.report_language);
  const [cvss, setCvss] = useState<CvssVersion>(project.cvss_version);
  const [nameError, setNameError] = useState("");
  const [notice, setNotice] = useState<{ tone: "success" | "error"; text: string } | null>(
    renamed ? { tone: "success", text: "Settings saved." } : null,
  );
  const [busy, setBusy] = useState(false);

  function invalidName(text: string) {
    setNameError(text);
    setNotice({ tone: "error", text: "Fix the highlighted field to save." });
    nameRef.current?.focus();
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setNotice(null);
    if (!NAME_PATTERN.test(name)) {
      invalidName(NAME_ERROR);
      return;
    }
    setNameError("");
    const changes = {
      ...(name !== project.name ? { name } : {}),
      ...(description.trim() !== project.description ? { description: description.trim() } : {}),
      ...(language !== project.report_language ? { report_language: language } : {}),
      ...(cvss !== project.cvss_version ? { cvss_version: cvss } : {}),
    };
    if (Object.keys(changes).length === 0) {
      setNotice({ tone: "success", text: "Settings saved." });
      return;
    }
    setBusy(true);
    try {
      const { data, error: err } = await api.PATCH("/api/v1/projects/{projectId}", {
        params: { path: { projectId: project.id } },
        body: changes,
      });
      if (!data) {
        const code = errorCode(err);
        if (code === "name_taken") invalidName(errorText(err));
        else if (code === "invalid request" && "name" in changes) invalidName(NAME_ERROR);
        else setNotice({ tone: "error", text: errorText(err) });
        return;
      }
      setDescription(data.description);
      setNotice({ tone: "success", text: "Settings saved." });
      if (data.name !== project.name) {
        // The URL follows the new name.
        qc.setQueryData([...PROJECTS_KEY, "byName", data.name], data);
        void navigate(`/projects/${data.name}/settings`, { replace: true, state: { saved: true } });
      }
      void refresh();
    } catch {
      setNotice({ tone: "error", text: errorText(null) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className={p.panel} onSubmit={submit} noValidate aria-label="Project settings">
      {notice && (
        <Notice tone={notice.tone} icon={notice.tone === "success" ? "check" : "alert"}>
          {notice.text}
        </Notice>
      )}
      <NameField ref={nameRef} value={name} onChange={setName} error={nameError} />
      <DescriptionField value={description} onChange={setDescription} />
      <SettingsFields language={language} cvss={cvss} onLanguage={setLanguage} onCvss={setCvss} />
      <div className={p.saveRow}>
        <Button type="submit" disabled={busy}>
          Save changes
        </Button>
        <span className={p.hint}>Renaming changes the project URL. Old links stop working.</span>
      </div>
    </form>
  );
}

/** Settings as read-only values (Analysts, Viewers, archived projects). */
function ReadOnly({ project, note }: { project: Project; note: boolean }) {
  return (
    <div className={cx(p.panel, p.readOnly)}>
      <dl className={p.dl}>
        <div>
          <dt>Name</dt>
          <dd>
            <span className={p.mono}>{project.name}</span>
          </dd>
        </div>
        <div>
          <dt>Description</dt>
          <dd>{project.description || <span className={p.muted}>—</span>}</dd>
        </div>
        <div>
          <dt>Report language</dt>
          <dd>{LANGUAGE_LABELS[project.report_language]}</dd>
        </div>
        <div>
          <dt>CVSS version shown</dt>
          <dd>{CVSS_LABELS[project.cvss_version]}</dd>
        </div>
        <div>
          <dt>Created</dt>
          <dd>
            {formatDate(project.created_at)} by{" "}
            <span className={p.mono}>{project.created_by.username}</span>
          </dd>
        </div>
      </dl>
      {note && (
        <p className={p.note}>
          <Icon name="info" size={14} />
          Only Managers and admins can change these settings.
        </p>
      )}
    </div>
  );
}
