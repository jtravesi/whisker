// Queries for the findings screens (F-011). What they show changes only when
// a tool of a scan finishes, so these queries do not poll: a project's list
// is keyed by the progress of its scans. The API is the authority on access (SEC-30/31).

import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api/client.ts";
import type { components } from "../../api/schema.gen.ts";
import { PROJECTS_KEY } from "../projects/api.ts";
import type { Filters } from "./filters.ts";
import { PAGE_SIZE, type VulnerabilityDetail } from "./format.ts";

export const FINDINGS_KEY = ["findings"] as const;

export type VulnerabilityList = components["schemas"]["VulnerabilityList"];
export type AllVulnerabilityList = components["schemas"]["AllVulnerabilityList"];

/** The filters as the API takes them, but for the project. */
function filterQuery(f: Filters) {
  return {
    limit: PAGE_SIZE,
    offset: f.page * PAGE_SIZE,
    ...(f.q && { q: f.q }),
    ...(f.severity && { severity: f.severity }),
    ...(f.status && { status: f.status }),
    ...(f.category && { category: f.category }),
    ...(f.tool && { tool: f.tool }),
    ...(f.cwe !== null && { cwe: f.cwe }),
    ...(f.owasp && { owasp: f.owasp }),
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
          query: filterQuery(filters),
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
 * Saves a triage change (F-012) and then reads again what it shows in: the
 * vulnerability, the lists and the projects' counts. That happens whatever the
 * answer, because a refusal means that the page is out of date.
 * - unknown: no answer, or a server error: it may have been saved.
 * - changed: refused, the status was no longer the one seen.
 * - stale: saved, but the vulnerability could not be read again.
 */
export function useTriage(projectId: string, vulnerabilityId: string) {
  const qc = useQueryClient();
  return async (
    body: components["schemas"]["TriageRequest"],
  ): Promise<"saved" | "stale" | "changed" | "failed" | "unknown"> => {
    const refresh = () =>
      Promise.all([
        qc.invalidateQueries({ queryKey: FINDINGS_KEY }),
        qc.invalidateQueries({ queryKey: PROJECTS_KEY }),
      ]);
    let status = 0;
    let code: string | undefined;
    try {
      const { response, error } = await api.POST(
        "/api/v1/projects/{projectId}/vulnerabilities/{vulnerabilityId}/triage",
        { params: { path: { projectId, vulnerabilityId } }, body },
      );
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
    // Without the new status there is nothing to show: it is a failure.
    return code === "status_changed" &&
      read?.status === "success" &&
      read.data?.status !== body.seen_status
      ? "changed"
      : "failed";
  };
}
