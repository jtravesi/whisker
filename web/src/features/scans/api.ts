// Queries for the scan screens. The server only knows states, so screens
// poll while something is in progress and stop once it has finished
// (F-003, F-004). The API is the authority on access (SEC-30/31).

import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api/client.ts";
import type { components } from "../../api/schema.gen.ts";
import { NO_SCAN_FILTERS, type ScanFilters } from "./filters.ts";
import {
  isActive,
  PAGE_SIZE,
  type CodeUpload,
  type ProjectCode,
  type Scan,
  type ScanToolInfo,
} from "./format.ts";

/** Prefix of every scan query: invalidating it refreshes them all. */
export const SCANS_KEY = ["scans"] as const;

export const LIST_POLL_MS = 5000;
const SCAN_POLL_MS = 3000;
const UPLOAD_POLL_MS = 2000;
const TOOLS_POLL_MS = 10_000;

type ScanList = components["schemas"]["ScanList"];
type AllScanList = components["schemas"]["AllScanList"];

/** The filters as the API takes them, but for the project. */
function filterQuery(f: ScanFilters, limit: number) {
  return {
    limit,
    offset: f.page * limit,
    ...(f.status.length && { status: [...f.status] }),
    ...(f.launchedBy && { launched_by: f.launchedBy }),
  };
}

const pollWhileActive = (q: { state: { data?: { scans: Scan[] } | undefined } }) =>
  q.state.data?.scans.some((s) => isActive(s.status)) ? LIST_POLL_MS : false;

/** A page of the project's scans, newest first; without filters, the newest 50. */
export function useScans(
  projectId: string,
  filters: ScanFilters = NO_SCAN_FILTERS,
  enabled = true,
) {
  return useQuery({
    queryKey: [...SCANS_KEY, projectId, "list", filters],
    queryFn: async (): Promise<ScanList> => {
      const { data, response } = await api.GET("/api/v1/projects/{projectId}/scans", {
        params: { path: { projectId }, query: filterQuery(filters, PAGE_SIZE) },
      });
      if (!data) throw new Error(`GET scans failed: ${response.status}`);
      return data;
    },
    enabled,
    placeholderData: keepPreviousData,
    refetchInterval: pollWhileActive,
  });
}

/**
 * The same for every project the caller can see, or for the one with
 * projectId, whose name is filters.project. While the next page loads, the
 * data is still the previous one: `of` says which project it is of.
 */
export function useAllScans(projectId: string | null, filters: ScanFilters, enabled = true) {
  return useQuery({
    queryKey: [...SCANS_KEY, "all", projectId, filters],
    queryFn: async (): Promise<AllScanList & { of: string | null }> => {
      const { data, response } = await api.GET("/api/v1/scans", {
        params: {
          query: {
            ...filterQuery(filters, PAGE_SIZE),
            ...(projectId && { project_id: projectId }),
          },
        },
      });
      if (!data) throw new Error(`GET all scans failed: ${response.status}`);
      return { ...data, of: projectId };
    },
    enabled,
    placeholderData: keepPreviousData,
    refetchInterval: pollWhileActive,
  });
}

/** A scan of the project, or null when it does not exist (or is not visible). */
export function useScan(projectId: string, scanId: string, enabled = true) {
  return useQuery({
    queryKey: [...SCANS_KEY, projectId, "scan", scanId],
    queryFn: async (): Promise<Scan | null> => {
      const { data, response } = await api.GET("/api/v1/projects/{projectId}/scans/{scanId}", {
        params: { path: { projectId, scanId } },
      });
      // 400: the id in the URL is not a UUID.
      if (response.status === 404 || response.status === 400) return null;
      if (!data) throw new Error(`GET scan failed: ${response.status}`);
      return data;
    },
    enabled,
    refetchInterval: (q) => (q.state.data && isActive(q.state.data.status) ? SCAN_POLL_MS : false),
  });
}

/** An upload, polled while the worker has not finished extracting it. */
export function useUpload(projectId: string, uploadId: string | null) {
  return useQuery({
    queryKey: [...SCANS_KEY, projectId, "upload", uploadId],
    queryFn: async (): Promise<CodeUpload | null> => {
      const { data, response } = await api.GET("/api/v1/projects/{projectId}/uploads/{uploadId}", {
        params: { path: { projectId, uploadId: uploadId ?? "" } },
      });
      if (response.status === 404) return null;
      if (!data) throw new Error(`GET upload failed: ${response.status}`);
      return data;
    },
    enabled: uploadId !== null,
    refetchInterval: (q) => {
      const status = q.state.data?.status;
      return status === "uploaded" || status === "extracting" ? UPLOAD_POLL_MS : false;
    },
  });
}

export function useProjectCode(projectId: string, enabled = true) {
  return useQuery({
    queryKey: [...SCANS_KEY, projectId, "code"],
    queryFn: async (): Promise<ProjectCode> => {
      const { data, response } = await api.GET("/api/v1/projects/{projectId}/code", {
        params: { path: { projectId } },
      });
      if (!data) throw new Error(`GET code failed: ${response.status}`);
      return data;
    },
    enabled,
  });
}

/** The server's tools, polled while one waits for its database (F-005). */
export function useScanTools() {
  return useQuery({
    queryKey: [...SCANS_KEY, "tools"],
    queryFn: async (): Promise<ScanToolInfo[]> => {
      const { data, response } = await api.GET("/api/v1/scan-tools");
      if (!data) throw new Error(`GET scan-tools failed: ${response.status}`);
      return data.tools;
    },
    refetchInterval: (q) => (q.state.data?.some((t) => !t.available) ? TOOLS_POLL_MS : false),
  });
}

/** Refreshes every scan query of a project after a change. */
export function useRefreshScans(projectId: string) {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: [...SCANS_KEY, projectId] });
}
