// Queries for the findings screens (F-011). What they show changes only when
// a tool of a scan finishes, so these queries do not poll: a project's list
// is keyed by the progress of its scans. The API is the authority on access (SEC-30/31).

import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api/client.ts";
import type { components } from "../../api/schema.gen.ts";
import { PROJECTS_KEY } from "../projects/api.ts";
import { keysOf, type Filters } from "./filters.ts";
import { PAGE_SIZE, STATUS_LABELS, type TextField, type VulnerabilityDetail } from "./format.ts";

export const FINDINGS_KEY = ["findings"] as const;

export type VulnerabilityList = components["schemas"]["VulnerabilityList"];
export type AllVulnerabilityList = components["schemas"]["AllVulnerabilityList"];

/** The filters as the API takes them, but for the project. */
function filterQuery(f: Filters) {
  return {
    limit: PAGE_SIZE,
    offset: f.page * PAGE_SIZE,
    ...(f.q && { q: f.q }),
    ...(f.severity.length && { severity: [...f.severity] }),
    // Without it, the API takes its default: every status has to be named.
    ...(f.status && { status: f.status.length ? [...f.status] : keysOf(STATUS_LABELS) }),
    ...(f.category.length && { category: [...f.category] }),
    ...(f.tool.length && { tool: [...f.tool] }),
    ...(f.mode.length && { mode: [...f.mode] }),
    ...(f.cwe.length && { cwe: [...f.cwe] }),
    ...(f.owasp.length && { owasp: [...f.owasp] }),
    ...(f.cvss && { cvss: f.cvss }),
    ...(f.scan && { scan_id: f.scan }),
    ...(f.isNew && { new: true }),
  };
}

/**
 * A page of the project's vulnerabilities that match the filters, most
 * severe first. progress changes whenever a scan or one of its tools
 * finishes (scanProgress), which lists again.
 */
export function useVulnerabilities(
  projectId: string,
  filters: Filters,
  progress: string,
  enabled = true,
) {
  return useQuery({
    queryKey: [...FINDINGS_KEY, projectId, "list", filters, progress],
    queryFn: async (): Promise<VulnerabilityList> => {
      const { data, response } = await api.GET("/api/v1/projects/{projectId}/vulnerabilities", {
        params: {
          path: { projectId },
          query: {
            ...filterQuery(filters),
            ...(filters.foundAs.length && { found_as: [...filters.foundAs] }),
          },
        },
      });
      if (!data) throw new Error(`GET vulnerabilities failed: ${response.status}`);
      return data;
    },
    enabled,
    // Keeps the rows of the same project while the next ones load.
    placeholderData: (prev, prevQuery) => (prevQuery?.queryKey[1] === projectId ? prev : undefined),
  });
}

/**
 * The same for every project the caller can see, or for the one with
 * projectId, whose name is filters.project.
 */
export function useAllVulnerabilities(
  projectId: string | null,
  filters: Filters,
  progress: string,
  enabled: boolean,
) {
  return useQuery({
    queryKey: [...FINDINGS_KEY, "all", projectId, filters, progress],
    queryFn: async (): Promise<AllVulnerabilityList> => {
      const { data, response } = await api.GET("/api/v1/vulnerabilities", {
        params: { query: { ...filterQuery(filters), ...(projectId && { project_id: projectId }) } },
      });
      if (!data) throw new Error(`GET all vulnerabilities failed: ${response.status}`);
      return data;
    },
    enabled,
    placeholderData: keepPreviousData,
  });
}

const vulnerabilityKey = (projectId: string, id: string) =>
  [...FINDINGS_KEY, projectId, "vulnerability", id] as const;

/** A vulnerability of the project, or null when it does not exist (or is not visible). */
export function useVulnerability(projectId: string, vulnerabilityId: string) {
  return useQuery({
    queryKey: vulnerabilityKey(projectId, vulnerabilityId),
    queryFn: async (): Promise<VulnerabilityDetail | null> => {
      const { data, response } = await api.GET(
        "/api/v1/projects/{projectId}/vulnerabilities/{vulnerabilityId}",
        { params: { path: { projectId, vulnerabilityId } } },
      );
      // 400: the id in the URL is not a UUID.
      if (response.status === 404 || response.status === 400) return null;
      if (!data) throw new Error(`GET vulnerability failed: ${response.status}`);
      return data;
    },
  });
}

/**
 * How saving a change ended. changed: refused, the vulnerability was no longer
 * as the user saw it. stale: saved, but it could not be read again. unknown: no
 * answer, or a server error: it may have been saved.
 */
export type Saved = "saved" | "stale" | "changed" | "failed" | "unknown";

/**
 * Saves a change to a vulnerability (F-012) and then reads again what it shows
 * in: its page, the lists and the projects' counts. That happens whatever the
 * answer, because a refusal means that the page is out of date.
 */
function useChange(projectId: string, vulnerabilityId: string) {
  const qc = useQueryClient();
  return async (
    call: () => Promise<{ response: Response; error?: components["schemas"]["Error"] }>,
    conflicts: string[],
    changed: (now: VulnerabilityDetail) => boolean,
  ): Promise<Saved> => {
    const refresh = () =>
      Promise.all([
        qc.invalidateQueries({ queryKey: FINDINGS_KEY }),
        qc.invalidateQueries({ queryKey: PROJECTS_KEY }),
      ]);
    let status = 0;
    let code: string | undefined;
    try {
      const { response, error } = await call();
      status = response.status;
      code = error?.error;
    } catch {
      // No answer: handled below.
    }
    if (status === 0 || status >= 500) {
      // Not awaited: without a connection it would not end.
      void refresh();
      return "unknown";
    }
    await refresh();
    const read = qc.getQueryState<VulnerabilityDetail | null>(
      vulnerabilityKey(projectId, vulnerabilityId),
    );
    if (status < 300) return read?.status === "error" ? "stale" : "saved";
    // Without what it is now there is nothing to show: it is a failure.
    return code &&
      conflicts.includes(code) &&
      read?.status === "success" &&
      read.data &&
      changed(read.data)
      ? "changed"
      : "failed";
  };
}

/** Saves a status, a comment or both. */
export function useTriage(projectId: string, vulnerabilityId: string) {
  const save = useChange(projectId, vulnerabilityId);
  return (body: components["schemas"]["TriageRequest"]) =>
    save(
      () =>
        api.POST("/api/v1/projects/{projectId}/vulnerabilities/{vulnerabilityId}/triage", {
          params: { path: { projectId, vulnerabilityId } },
          body,
        }),
      ["status_changed"],
      (now) => now.status !== body.seen_status,
    );
}

/**
 * Edits report texts, or restores the tool's with null. When someone else had
 * changed them, version is that of the texts read afterwards.
 */
export function useSaveTexts(projectId: string, vulnerabilityId: string) {
  const save = useChange(projectId, vulnerabilityId);
  return async (
    version: number,
    texts: Partial<Record<TextField, string | null>>,
  ): Promise<{ result: Saved; version: number }> => {
    let read = version;
    const result = await save(
      () =>
        api.PATCH("/api/v1/projects/{projectId}/vulnerabilities/{vulnerabilityId}/texts", {
          params: { path: { projectId, vulnerabilityId } },
          body: { version, texts },
        }),
      ["texts_changed"],
      (now) => {
        read = now.texts.version;
        return read !== version;
      },
    );
    return { result, version: read };
  };
}

/** Adjusts the vector of one CVSS version, or restores the original with null (F-013). */
export function useAdjustScore(projectId: string, vulnerabilityId: string) {
  const save = useChange(projectId, vulnerabilityId);
  return (body: components["schemas"]["AdjustScoreRequest"]) =>
    save(
      () =>
        api.POST("/api/v1/projects/{projectId}/vulnerabilities/{vulnerabilityId}/score", {
          params: { path: { projectId, vulnerabilityId } },
          body,
        }),
      ["vector_changed", "cvss_version_changed"],
      () => true,
    );
}

/** The score of a vector, or of none. Each vector has its own answer, so a late one never shows for another. */
export function useVectorScore(vector: string | null) {
  return useQuery({
    queryKey: ["cvss", vector],
    queryFn: async () => {
      const { data, response } = await api.GET("/api/v1/cvss", {
        params: { query: { vector: vector ?? "" } },
      });
      if (!data) throw new Error(`GET cvss failed: ${response.status}`);
      return data;
    },
    enabled: vector !== null,
    staleTime: Infinity,
  });
}
