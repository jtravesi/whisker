// Queries for the findings screens (F-011). What they show changes only when
// a tool of a scan finishes, so these queries do not poll: a project's list
// is keyed by the progress of its scans. The API is the authority on access (SEC-30/31).

import { keepPreviousData, useQuery } from "@tanstack/react-query";

import { api } from "../../api/client.ts";
import type { components } from "../../api/schema.gen.ts";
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

/** A vulnerability of the project, or null when it does not exist (or is not visible). */
export function useVulnerability(projectId: string, vulnerabilityId: string) {
  return useQuery({
    queryKey: [...FINDINGS_KEY, projectId, "vulnerability", vulnerabilityId],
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
