// Queries for the findings screens (F-011). What they show changes only when
// a tool of a scan finishes, so these queries do not poll: the list is keyed
// by the progress of the project's scans. The API is the authority on access (SEC-30/31).

import { useQuery } from "@tanstack/react-query";

import { api } from "../../api/client.ts";
import { PAGE_SIZE, type Vulnerability, type VulnerabilityDetail } from "./format.ts";

export const FINDINGS_KEY = ["findings"] as const;

/**
 * One page of the project's open vulnerabilities, or of all those a scan
 * found, most severe first. progress changes whenever a scan or one of its
 * tools finishes (scanProgress), which lists again.
 */
export function useVulnerabilities(
  projectId: string,
  scanId: string | null,
  progress: string,
  page: number,
) {
  return useQuery({
    queryKey: [...FINDINGS_KEY, projectId, "list", scanId, progress, page],
    queryFn: async (): Promise<{ vulnerabilities: Vulnerability[]; total: number }> => {
      const { data, response } = await api.GET("/api/v1/projects/{projectId}/vulnerabilities", {
        params: {
          path: { projectId },
          query: {
            limit: PAGE_SIZE,
            offset: page * PAGE_SIZE,
            ...(scanId === null ? {} : { scan_id: scanId }),
          },
        },
      });
      if (!data) throw new Error(`GET vulnerabilities failed: ${response.status}`);
      return data;
    },
    // Keeps the rows while the next page loads, not when the project or the choice changes.
    placeholderData: (prev, prevQuery) =>
      prevQuery?.queryKey[1] === projectId && prevQuery.queryKey[3] === scanId ? prev : undefined,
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
