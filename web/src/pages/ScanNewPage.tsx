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
  STILL_EXTRACTING,
  type ScanMode,
  type ScanTool,
} from "../features/scans/format.ts";
import s from "../features/scans/scans.module.css";
import { Choice, TargetForm } from "../features/scans/TargetForm.tsx";
import { ToolBox } from "../features/scans/ToolBox.tsx";
import { UploadPanel, useUploadFlow } from "../features/scans/UploadPanel.tsx";

/**
 * New scan (designs: ScanNew, 0.1 frame, ScanNew03 to 05): the mode, what it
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
  const modeTools = offered.data?.filter((t) => t.mode === mode);
  // Every available tool runs unless it is unchecked (F-005). Those that the
  // mode needs go first.
  const [unchecked, setUnchecked] = useState<ScanTool[]>([]);
  const optional = modeTools?.filter((t) => !t.required);
  const tools = [
    ...(modeTools ?? []).filter((t) => t.required),
    ...(optional ?? []).filter((t) => t.available && !unchecked.includes(t.tool)),
  ].map((t) => t.tool);
  const boxes = optional?.map((info) => (
    <ToolBox
      key={info.tool}
      info={info}
      checked={tools.includes(info.tool)}
      onToggle={(on) => toggle(info.tool, on)}
    />
  ));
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
    ...(upload ? [upload.file_name + (extracting ? STILL_EXTRACTING : "")] : []),
  ].join(" · ");

  const modes = (
    <fieldset className={s.choices}>
      <legend>Mode</legend>
      <div className={cx(s.choiceGrid, s.four)}>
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
        <Choice
          name="mode"
          icon="link"
          title={MODE_LABELS.white_box}
          checked={mode === "white_box"}
          onChoose={() => setMode("white_box")}
        >
          Source code and a target. SAST and DAST, correlated.
        </Choice>
      </div>
    </fieldset>
  );
  if (mode !== "sast") {
    return (
      <>
        {modes}
        {mode === "white_box" && (
          <UploadPanel flow={flow} maxBytes={maxBytes}>
            <Notice tone="info" icon="info">
              Upload the version that runs in the target. whisker cannot check that they match.
            </Notice>
          </UploadPanel>
        )}
        <TargetForm
          mode={mode}
          code={{ upload: ready ? upload : null, extracting, tools, boxes }}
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
            {boxes}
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
