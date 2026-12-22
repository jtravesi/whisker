import { useState, type ReactNode } from "react";

import { api } from "../../api/client.ts";
import { Dialog } from "../../components/Dialog.tsx";
import type { IconName } from "../../components/icons.tsx";
import { Button, Notice } from "../../components/ui.tsx";
import { errorCode } from "../projects/format.ts";
import { useRefreshScans } from "./api.ts";
import { scanErrorText, type DeletedCode } from "./format.ts";
import s from "./scans.module.css";

type Result = { data?: unknown; error?: unknown; response: Response };

/** A confirmation whose action may fail; failures show above the text. */
function ConfirmDialog({
  title,
  width,
  keep,
  confirm,
  icon,
  run,
  onClose,
  onDone,
  children,
}: {
  title: string;
  width: number;
  keep: string;
  confirm: string;
  icon: IconName;
  run: () => Promise<Result>;
  onClose: () => void;
  onDone: (data: unknown) => void;
  children: ReactNode;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function go() {
    setBusy(true);
    setError("");
    try {
      const { data, error: err, response } = await run();
      if (response.ok) {
        onDone(data);
        onClose();
        return;
      }
      setError(scanErrorText(errorCode(err), "The change could not be made. Try again."));
    } catch {
      setError("The change could not be made. Try again.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <Dialog open title={title} width={width} onClose={onClose}>
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      {children}
      <div className={s.buttons}>
        <Button variant="secondary" onClick={onClose}>
          {keep}
        </Button>
        <Button variant="danger" icon={icon} disabled={busy} onClick={() => void go()}>
          {confirm}
        </Button>
      </div>
    </Dialog>
  );
}

/** Cancel scan (design: ScanDialogs). Analysts and above, also on archived projects. */
export function CancelScanDialog({
  projectId,
  scan,
  onClose,
}: {
  projectId: string;
  scan: { id: string; number: number };
  onClose: () => void;
}) {
  const refresh = useRefreshScans(projectId);
  return (
    <ConfirmDialog
      title={`Cancel scan #${scan.number}?`}
      width={420}
      keep="Keep running"
      confirm="Cancel scan"
      icon="stop"
      onClose={onClose}
      onDone={() => void refresh()}
      run={() =>
        api.POST("/api/v1/projects/{projectId}/scans/{scanId}/cancel", {
          params: { path: { projectId, scanId: scan.id } },
        })
      }
    >
      <p className={s.dialogText}>
        Running tools are stopped. Findings from tools that already finished are kept.
      </p>
    </ConfirmDialog>
  );
}

/** Delete uploaded code (design: ScanDialogs). Managers, also on archived projects. */
export function DeleteCodeDialog({
  project,
  onClose,
  onDeleted,
}: {
  project: { id: string; name: string };
  onClose: () => void;
  onDeleted: (result: DeletedCode) => void;
}) {
  const refresh = useRefreshScans(project.id);
  return (
    <ConfirmDialog
      title="Delete uploaded code?"
      width={460}
      keep="Cancel"
      confirm="Delete code"
      icon="trash"
      onClose={onClose}
      onDone={(data) => {
        onDeleted(data as DeletedCode);
        void refresh();
      }}
      run={() =>
        api.DELETE("/api/v1/projects/{projectId}/uploads", {
          params: { path: { projectId: project.id } },
        })
      }
    >
      <p className={s.dialogText}>
        Every uploaded archive and extracted file of <span className={s.mono}>{project.name}</span>{" "}
        is deleted. This cannot be undone.
      </p>
      <ul className={s.dialogList}>
        <li>Findings, scans and reports are kept.</li>
        <li>Code used by a queued or running scan is kept.</li>
        <li>Code views in findings show the stored snippet only.</li>
      </ul>
    </ConfirmDialog>
  );
}

function uploads(n: number): string {
  return `${n} upload${n === 1 ? "" : "s"}`;
}

/** The notice shown on the Scans tab after deletion (design: ScanDialogs, Result notice). */
export function deletedText({ deleted, in_use }: DeletedCode): string {
  const parts = [deleted > 0 ? `Deleted the code of ${uploads(deleted)}.` : "No code was deleted."];
  if (in_use === 1) parts.push("1 upload is in use by a queued or running scan and was kept.");
  if (in_use > 1) {
    parts.push(`${uploads(in_use)} are in use by queued or running scans and were kept.`);
  }
  return parts.join(" ");
}
