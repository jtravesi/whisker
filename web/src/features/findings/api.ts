// Queries for the findings screens (F-011). What they show changes only when
// a tool of a scan finishes, so these queries do not poll: the list is keyed
// by the progress of the project's scans. The API is the authority on access (SEC-30/31).

import { useQuery } from "@tanstack/react-query";

import { api } from "../../api/client.ts";
import type { components } from "../../api/schema.gen.ts";
import type { Filters } from "./filters.ts";
import { PAGE_SIZE, type VulnerabilityDetail } from "./format.ts";

export const FINDINGS_KEY = ["findings"] as const;

export type VulnerabilityList = components["schemas"]["VulnerabilityList"];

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
      const f = filters;
      const { data, response } = await api.GET("/api/v1/projects/{projectId}/vulnerabilities", {
        params: {
          path: { projectId },
          query: {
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
