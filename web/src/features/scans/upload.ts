// Archive upload with real progress (design: ScanNew, Uploading). fetch,
// and so openapi-fetch, cannot report upload progress, so this one request
// uses XMLHttpRequest. It follows the API client's rules: same origin, the
// session's CSRF token on the POST (SEC-24), and a 401 ends the session.

import { getCsrfToken, reportUnauthorized } from "../../api/client.ts";
import type { CodeUpload } from "./format.ts";

export type UploadFailure =
  /** The connection broke, or the server gave no usable answer. */
  | { kind: "network" }
  /** The caller aborted it (Cancel upload, leaving the page). */
  | { kind: "aborted" }
  /** The server refused it, with the contract's error code. */
  | { kind: "refused"; status: number; code: string };

export type UploadResult = { ok: true; upload: CodeUpload } | ({ ok: false } & UploadFailure);

function parseBody(xhr: XMLHttpRequest): unknown {
  try {
    return JSON.parse(xhr.responseText) as unknown;
  } catch {
    return null;
  }
}

function isUpload(body: unknown): body is CodeUpload {
  return typeof body === "object" && body !== null && "id" in body && "status" in body;
}

/** Streams file to the project's uploads (POST …/uploads, octet-stream). */
export function uploadArchive(
  projectId: string,
  file: File,
  {
    onProgress,
    signal,
  }: { onProgress: (sent: number, total: number) => void; signal: AbortSignal },
): Promise<UploadResult> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve({ ok: false, kind: "aborted" });
      return;
    }
    const xhr = new XMLHttpRequest();
    const url =
      `/api/v1/projects/${encodeURIComponent(projectId)}/uploads` +
      `?filename=${encodeURIComponent(file.name)}`;
    xhr.open("POST", url);
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    const token = getCsrfToken();
    if (token) xhr.setRequestHeader("X-CSRF-Token", token);

    const onAbort = () => xhr.abort();
    signal.addEventListener("abort", onAbort, { once: true });
    const done = (r: UploadResult) => {
      signal.removeEventListener("abort", onAbort);
      resolve(r);
    };

    xhr.upload.onprogress = (e) => {
      onProgress(e.loaded, e.lengthComputable ? e.total : file.size);
    };
    xhr.onabort = () => done({ ok: false, kind: "aborted" });
    xhr.onerror = () => done({ ok: false, kind: "network" });
    xhr.ontimeout = () => done({ ok: false, kind: "network" });
    xhr.onload = () => {
      const body = parseBody(xhr);
      if (xhr.status === 201 && isUpload(body)) {
        done({ ok: true, upload: body });
        return;
      }
      if (xhr.status === 401) reportUnauthorized();
      if (xhr.status === 0) {
        done({ ok: false, kind: "network" });
        return;
      }
      const code = typeof body === "object" && body && "error" in body ? String(body.error) : "";
      done({ ok: false, kind: "refused", status: xhr.status, code });
    };
    xhr.send(file);
  });
}
