import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router";

import { api } from "../api/client.ts";
import { Button, cx, Notice } from "../components/ui.tsx";
import { canAnalyse, canManage, errorCode, isArchived } from "../features/projects/format.ts";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import { useProjectCode, useRefreshScans, useScanTools } from "../features/scans/api.ts";
import {
  isUsable,
  MODE_LABELS,
  MODE_SHORT,
  scanErrorText,
  toolLine,
  TOOLS,
  type ScanMode,
  type ScanTool,
} from "../features/scans/format.ts";
import s from "../features/scans/scans.module.css";
import { Choice, TargetForm } from "../features/scans/TargetForm.tsx";
import { UploadPanel, useUploadFlow } from "../features/scans/UploadPanel.tsx";

/**
 * New scan (designs: ScanNew, 0.1 frame, ScanNew03 and 04): the mode, what it
 * scans, its tools and the launch bar. Analysts and above, on active projects.
 */
export function ScanNewPage() {
  const { project, me } = useProjectContext();
  if (isArchived(project)) {
    return (
      <Notice tone="error" icon="alert">
        This project is archived. Restore it to launch scans.
      </Notice>
    );
  }
  if (!canAnalyse(project, me)) {
    return (
      <Notice tone="error" icon="alert">
        Your role in this project does not allow launching scans. A Manager or Analyst can.
      </Notice>
    );
  }
  return (
    <NewScanForm
      projectId={project.id}
      projectName={project.name}
      manager={canManage(project, me)}
    />
  );
}

function NewScanForm({
  projectId,
  projectName,
  manager,
}: {
  projectId: string;
  projectName: string;
  manager: boolean;
}) {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const wanted = params.get("target");
  // The code panel's state is here, so that an upload goes on while the
  // other modes are open.
  const [mode, setMode] = useState<ScanMode>(wanted ? "black_box" : "sast");
  const refresh = useRefreshScans(projectId);
  const code = useProjectCode(projectId);
  const maxBytes = code.data?.max_archive_bytes;
  const flow = useUploadFlow(projectId, maxBytes);
  const offered = useScanTools();
  // The tools for a target have their own mode.
  const codeTools = offered.data?.filter((t) => t.mode === "sast");
  // Every available tool runs unless it is unchecked (F-005).
  const [unchecked, setUnchecked] = useState<ScanTool[]>([]);
  const tools = (codeTools ?? [])
    .filter((t) => t.available && !unchecked.includes(t.tool))
    .map((t) => t.tool);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const upload = flow.upload;
  const ready = upload !== null && isUsable(upload);
  const extracting = upload?.status === "uploaded" || upload?.status === "extracting";

  function toggle(tool: ScanTool, on: boolean) {
    setUnchecked((ts) => (on ? ts.filter((t) => t !== tool) : [...ts, tool]));
  }

  async function launch() {
    if (!upload) return;
    setBusy(true);
    setError("");
    try {
      const { data, error: err } = await api.POST("/api/v1/projects/{projectId}/scans", {
        params: { path: { projectId } },
        body: { mode: "sast", upload_id: upload.id, tools },
      });
      if (data) {
        void refresh();
        void navigate(`/projects/${projectName}/scans/${data.id}`);
        return;
      }
      if (errorCode(err) === "tool_unavailable") void offered.refetch();
      setError(scanErrorText(errorCode(err), "The scan could not be launched. Try again."));
    } catch {
      setError("The scan could not be launched. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const summary = [
    MODE_SHORT.sast,
    `${tools.length} tool${tools.length === 1 ? "" : "s"}`,
    ...(upload
      ? [upload.file_name + (extracting ? " (still extracting, the scan waits)" : "")]
      : []),
  ].join(" · ");

  const modes = (
    <fieldset className={s.choices}>
      <legend>Mode</legend>
      <div className={cx(s.choiceGrid, s.three)}>
        <Choice
          name="mode"
          icon="code"
          title={MODE_LABELS.sast}
          checked={mode === "sast"}
          onChoose={() => setMode("sast")}
        >
          Source code. Opengrep, Trivy dependencies and secrets.
        </Choice>
        <Choice
          name="mode"
          icon="globe"
          title={MODE_LABELS.black_box}
          checked={mode === "black_box"}
          onChoose={() => setMode("black_box")}
        >
          A target URL. ZAP, no login.
        </Choice>
        <Choice
          name="mode"
          icon="users"
          title={MODE_LABELS.gray_box}
          checked={mode === "gray_box"}
          onChoose={() => setMode("gray_box")}
        >
          A target and a test user. ZAP signs in first.
        </Choice>
      </div>
    </fieldset>
  );
  if (mode !== "sast") {
    return (
      <>
        {modes}
        <TargetForm
          mode={mode}
          projectId={projectId}
          projectName={projectName}
          manager={manager}
          wanted={wanted}
        />
      </>
    );
  }
  return (
    <>
      {modes}
      <div className={s.newGrid}>
        <UploadPanel flow={flow} maxBytes={maxBytes} />
        <section className={s.section} aria-labelledby="tools-title">
          <h2 id="tools-title" className={s.sectionTitle}>
            Tools
          </h2>
          <div className={s.stack} role="group" aria-labelledby="tools-code">
            <span id="tools-code" className={s.groupLabel}>
              Code
            </span>
            {offered.isError && !offered.data && (
              <Notice tone="error" icon="alert">
                The tools could not be loaded. Reload the page to try again.
              </Notice>
            )}
            {codeTools?.map((info) => {
              const t = info.tool;
              return (
                <label key={t} className={cx(s.toolOption, !info.available && s.toolOff)}>
                  <input
                    type="checkbox"
                    checked={tools.includes(t)}
                    disabled={!info.available}
                    onChange={(e) => toggle(t, e.target.checked)}
                  />
                  <span className={s.toolText}>
                    <span className={s.toolName}>
                      {TOOLS[t].name}{" "}
                      <span className={s.toolKind}>· {TOOLS[t].kind.toLowerCase()}</span>
                    </span>
                    <span className={s.toolLine}>{toolLine(info)}</span>
                  </span>
                </label>
              );
            })}
          </div>
        </section>
      </div>
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      <div className={s.launchBar}>
        <span className={s.launchText}>{summary}</span>
        <Button
          icon="play"
          disabled={!ready || tools.length === 0 || busy}
          onClick={() => void launch()}
        >
          Launch scan
        </Button>
      </div>
    </>
  );
}
