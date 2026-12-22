// Queries for the findings screens (F-004). Findings do not change once a
// scan has stored them, so these queries do not poll. The API is the
// authority on access (SEC-30/31).

import { useQuery } from "@tanstack/react-query";

import { api } from "../../api/client.ts";
import { PAGE_SIZE, type Finding } from "./format.ts";

export const FINDINGS_KEY = ["findings"] as const;

/** One page of a scan's findings, most severe first. Disabled without a scan. */
export function useScanFindings(projectId: string, scanId: string | null, page: number) {
  return useQuery({
    queryKey: [...FINDINGS_KEY, projectId, "scan", scanId, page],
    queryFn: async (): Promise<{ findings: Finding[]; total: number }> => {
      const { data, response } = await api.GET(
        "/api/v1/projects/{projectId}/scans/{scanId}/findings",
        {
          params: {
            path: { projectId, scanId: scanId ?? "" },
            query: { limit: PAGE_SIZE, offset: page * PAGE_SIZE },
          },
        },
      );
      if (!data) throw new Error(`GET findings failed: ${response.status}`);
      return data;
    },
    enabled: scanId !== null,
    // Keeps the rows while the next page loads, not when the scan changes.
    placeholderData: (prev, prevQuery) => (prevQuery?.queryKey[3] === scanId ? prev : undefined),
  });
}

/** A finding of the project, or null when it does not exist (or is not visible). */
export function useFinding(projectId: string, findingId: string) {
  return useQuery({
    queryKey: [...FINDINGS_KEY, projectId, "finding", findingId],
    queryFn: async (): Promise<Finding | null> => {
      const { data, response } = await api.GET(
        "/api/v1/projects/{projectId}/findings/{findingId}",
        {
          params: { path: { projectId, findingId } },
        },
      );
      // 400: the id in the URL is not a UUID.
      if (response.status === 404 || response.status === 400) return null;
      if (!data) throw new Error(`GET finding failed: ${response.status}`);
      return data;
    },
  });
}
