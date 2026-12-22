import { useEffect, useRef, useState, type DragEvent } from "react";

import { Icon } from "../../components/icons.tsx";
import { Button, Chip, cx, Notice } from "../../components/ui.tsx";
import { useUpload } from "./api.ts";
import {
  ACCEPT,
  formatBytes,
  formatCount,
  REJECTIONS,
  rejectionText,
  type CodeUpload,
} from "./format.ts";
import { Spinner } from "./parts.tsx";
import s from "./scans.module.css";
import { uploadArchive, type UploadFailure } from "./upload.ts";

type Phase =
  | { kind: "empty" }
  | { kind: "uploading"; file: File; sent: number; total: number }
  /** Not stored: refused in the browser (sent false) or by the server. */
  | { kind: "refused"; file: File; sent: boolean; title: string; text: string; retry: boolean }
  | { kind: "network"; file: File; percent: number }
  /** Stored; `upload` is the server's answer until the first poll replaces it. */
  | { kind: "stored"; file: File; upload: CodeUpload };

function percentOf(sent: number, total: number): number {
  return total > 0 ? Math.min(100, Math.floor((sent / total) * 100)) : 0;
}

function overLimit(limit: number) {
  return {
    title: `This file is over ${formatBytes(limit)}.`,
    text: "It was not uploaded. Remove build output or dependency folders and try again.",
  };
}

/** What a server refusal tells the user (upload error codes, docs/api/openapi.yaml). */
function refusal(f: Extract<UploadFailure, { kind: "refused" }>, limit: number | undefined) {
  switch (f.code) {
    case "too_large":
      return { ...overLimit(limit ?? 0), retry: false };
    case "unsupported_archive":
      return {
        title: "This file is not a zip or tar.gz archive.",
        text: "It was not uploaded. Choose a .zip, .tar.gz or .tgz file.",
        retry: false,
      };
    case "busy":
      return {
        title: "The server is busy with other uploads.",
        text: "Wait a minute and try again.",
        retry: true,
      };
    case "storage_full":
      return {
        title: "The server has no space left for uploads.",
        text: "Ask an admin to free space, then try again.",
        retry: true,
      };
    case "archived":
      return {
        title: "This project is archived.",
        text: "Restore it to upload code.",
        retry: false,
      };
    case "forbidden":
      return {
        title: "Your role in this project does not allow uploads.",
        text: "A Manager or Analyst can upload code.",
        retry: false,
      };
    case "invalid request":
      return {
        title: "This file name is not accepted.",
        text: "Rename the file and try again.",
        retry: false,
      };
    default:
      return { title: "The upload failed.", text: "Try again.", retry: true };
  }
}

/**
 * The New scan upload: one archive at a time, streamed with progress, then
 * polled while the worker extracts it (design: ScanNew, upload states).
 */
export function useUploadFlow(projectId: string, maxBytes: number | undefined) {
  const [phase, setPhase] = useState<Phase>({ kind: "empty" });
  const abort = useRef<AbortController | null>(null);
  const stored = useUpload(projectId, phase.kind === "stored" ? phase.upload.id : null);

  // Leaving the page stops an upload in progress.
  useEffect(() => () => abort.current?.abort(), []);

  async function send(file: File) {
    abort.current?.abort();
    if (maxBytes !== undefined && file.size > maxBytes) {
      setPhase({ kind: "refused", file, sent: false, ...overLimit(maxBytes), retry: false });
      return;
    }
    const controller = new AbortController();
    abort.current = controller;
    setPhase({ kind: "uploading", file, sent: 0, total: file.size });
    let last = { sent: 0, total: file.size };
    const result = await uploadArchive(projectId, file, {
      signal: controller.signal,
      onProgress: (sent, total) => {
        last = { sent, total };
        setPhase({ kind: "uploading", file, sent, total });
      },
    });
    if (abort.current !== controller) return; // replaced by a newer choice
    abort.current = null;
    if (result.ok) {
      setPhase({ kind: "stored", file, upload: result.upload });
    } else if (result.kind === "aborted") {
      setPhase({ kind: "empty" });
    } else if (result.kind === "network") {
      setPhase({ kind: "network", file, percent: percentOf(last.sent, last.total) });
    } else {
      setPhase({ kind: "refused", file, sent: true, ...refusal(result, maxBytes) });
    }
  }

  return {
    phase,
    /** The stored upload as the server last reported it. */
    upload: phase.kind === "stored" ? (stored.data ?? phase.upload) : null,
    choose: (file: File) => void send(file),
    retry: () => {
      if (phase.kind === "network" || phase.kind === "refused") void send(phase.file);
    },
    cancel: () => abort.current?.abort(),
  };
}

export type UploadFlow = ReturnType<typeof useUploadFlow>;

export function UploadPanel({
  flow,
  maxBytes,
}: {
  flow: UploadFlow;
  maxBytes?: number | undefined;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const { phase, upload } = flow;
  const pick = () => input.current?.click();

  function onDrop(e: DragEvent) {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files[0];
    if (file) flow.choose(file);
  }

  const picker = (
    <input
      ref={input}
      type="file"
      accept={ACCEPT}
      hidden
      aria-label="Source archive"
      onChange={(e) => {
        const file = e.target.files?.[0];
        e.target.value = "";
        if (file) flow.choose(file);
      }}
    />
  );

  return (
    <section className={s.section} aria-labelledby="source-code-title">
      <h2 id="source-code-title" className={s.sectionTitle}>
        Source code
      </h2>
      <div className={s.stack}>
        {picker}
        {phase.kind === "empty" ? (
          <div
            className={cx(s.drop, dragging && s.dropActive)}
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
          >
            <span className={s.dropIcon}>
              <Icon name="upload" size={20} />
            </span>
            <span className={s.dropTitle}>Drop a source archive here</span>
            <span className={s.dropHint}>
              .zip, .tar.gz or .tgz{maxBytes !== undefined && ` · up to ${formatBytes(maxBytes)}`}
            </span>
            <Button variant="secondary" icon="file" onClick={pick}>
              Choose file
            </Button>
          </div>
        ) : (
          <FileBox phase={phase} upload={upload} flow={flow} pick={pick} />
        )}
        <span className={s.footnote}>Archives are extracted safely and never executed.</span>
      </div>
    </section>
  );
}

function FileBox({
  phase,
  upload,
  flow,
  pick,
}: {
  phase: Exclude<Phase, { kind: "empty" }>;
  upload: CodeUpload | null;
  flow: UploadFlow;
  pick: () => void;
}) {
  const size = formatBytes(phase.file.size);
  const rejected = phase.kind === "stored" && upload?.status === "rejected";
  const error = phase.kind === "refused" || phase.kind === "network" || rejected;

  let sub: string;
  let action = null;
  let body = null;
  switch (phase.kind) {
    case "uploading": {
      const pct = percentOf(phase.sent, phase.total);
      sub = `Uploading · ${formatBytes(phase.sent)} of ${formatBytes(phase.total)} · ${pct}%`;
      action = (
        <Button variant="secondary" className={s.smallButton} onClick={flow.cancel}>
          Cancel upload
        </Button>
      );
      body = (
        <div
          role="progressbar"
          aria-valuenow={pct}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label="Upload progress"
          className={s.progress}
        >
          <span className={s.progressFill} style={{ width: `${pct}%` }} />
        </div>
      );
      break;
    }
    case "refused":
      sub = `${size} · ${phase.sent ? "not uploaded" : "not sent"}`;
      // As in the Rejected state; with Retry, the row below offers it instead.
      if (!phase.retry) {
        action = (
          <Button variant="secondary" className={s.smallButton} onClick={pick}>
            Choose another file
          </Button>
        );
      }
      body = (
        <>
          <Notice tone="error" icon="alert">
            <strong>{phase.title}</strong> {phase.text}
          </Notice>
          <RetryRow retry={phase.retry ? flow.retry : null} pick={pick} />
        </>
      );
      break;
    case "network":
      sub = `Upload stopped at ${phase.percent}%`;
      body = (
        <>
          <Notice tone="error" icon="alert">
            <strong>The upload was interrupted.</strong> Check your connection and try again.
          </Notice>
          <RetryRow retry={flow.retry} pick={pick} />
        </>
      );
      break;
    case "stored":
      if (upload?.status === "ready") {
        const x = upload.extracted;
        sub = x
          ? `${size} · ${formatCount(x.files)} files · ${formatBytes(x.bytes)} extracted`
          : size;
        action = (
          <Button variant="secondary" className={s.smallButton} onClick={pick}>
            Replace
          </Button>
        );
        body = (
          <div className={s.row}>
            <Chip tone="success" icon="check">
              Ready
            </Chip>
          </div>
        );
      } else if (upload?.status === "rejected") {
        const reason = upload.reject_reason ?? "unsupported";
        sub = `${size} · uploaded`;
        action = (
          <Button variant="secondary" className={s.smallButton} onClick={pick}>
            Choose another file
          </Button>
        );
        body = (
          <Notice tone="error" icon="alert">
            <strong>Rejected: {REJECTIONS[reason].label}.</strong> {rejectionText(reason)}
          </Notice>
        );
      } else {
        sub = `${size} · uploaded`;
        body = (
          <>
            <div className={s.row} role="status">
              <Spinner />
              <span className={s.extracting}>Extracting safely…</span>
            </div>
            <span className={s.extractingHint}>
              You can launch the scan now. It waits until extraction finishes.
            </span>
          </>
        );
      }
      break;
  }

  return (
    <div className={cx(s.uploadBox, error && s.uploadBoxError)}>
      <div className={s.fileRow}>
        <span className={s.fileIcon}>
          <Icon name="archive" size={18} />
        </span>
        <div className={s.fileText}>
          <span className={s.fileName} title={phase.file.name}>
            {phase.file.name}
          </span>
          <span className={s.fileSub}>{sub}</span>
        </div>
        {action}
      </div>
      {body}
    </div>
  );
}

/** Retry keeps the chosen file (design: ScanNew, Network error). */
function RetryRow({ retry, pick }: { retry: (() => void) | null; pick: () => void }) {
  if (!retry) return null;
  return (
    <div className={s.row}>
      <Button compact icon="refresh" onClick={retry}>
        Retry upload
      </Button>
      <Button variant="secondary" compact onClick={pick}>
        Choose another file
      </Button>
    </div>
  );
}
