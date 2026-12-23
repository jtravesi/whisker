// Queries for the Dashboard and a project's Overview (F-011). The API is the
// authority on access (SEC-30/31).

import { useQuery } from "@tanstack/react-query";

import { api } from "../../api/client.ts";
import type { components } from "../../api/schema.gen.ts";
import { FINDINGS_KEY } from "../findings/api.ts";
import { scanProgress } from "../findings/VulnerabilityTable.tsx";
import type { Watch } from "../projects/api.ts";
import type { Project } from "../projects/format.ts";
import { LIST_POLL_MS, SCANS_KEY } from "../scans/api.ts";
import { isActive } from "../scans/format.ts";
import type { ListedScan } from "../scans/ScanTable.tsx";

export type Dashboard = components["schemas"]["Dashboard"];

const RECENT = 5;

/**
 * The counts of the project or, with null, of every project the caller can
 * see. They keep up with the scans listed; meanwhile, older ones that are not
 * may finish too. Triage refreshes them as well: the key is one of the
 * findings'.
 */
export function useDashboard(projectId: string | null, watch: Watch, enabled: boolean) {
  return useQuery({
    queryKey: [...FINDINGS_KEY, projectId ?? "all", "dashboard", watch.progress],
    queryFn: async (): Promise<Dashboard> => {
      const { data, response } = projectId
        ? await api.GET("/api/v1/projects/{projectId}/dashboard", {
            params: { path: { projectId } },
          })
        : await api.GET("/api/v1/dashboard");
      if (!data) throw new Error(`GET dashboard failed: ${response.status}`);
      return data;
    },
    enabled,
    // The previous counts stay while the new ones load.
    placeholderData: (prev) => prev,
    refetchInterval: watch.poll,
  });
}

/** The newest scans, of the project or of all, polled while one is active. */
export function useRecentScans(project: Project | null) {
  return useQuery({
    queryKey: [...SCANS_KEY, project?.id ?? "all", "recent"],
    queryFn: async (): Promise<ListedScan[]> => {
      const query = { limit: RECENT, offset: 0 };
      if (project) {
        const { data, response } = await api.GET("/api/v1/projects/{projectId}/scans", {
          params: { path: { projectId: project.id }, query },
        });
        if (!data) throw new Error(`GET scans failed: ${response.status}`);
        return data.scans.map((scan) => ({ scan, project: { name: project.name } }));
      }
      const { data, response } = await api.GET("/api/v1/scans", { params: { query } });
      if (!data) throw new Error(`GET all scans failed: ${response.status}`);
      return data.scans.map((scan) => ({ scan, project: scan.project }));
    },
    refetchInterval: (q) =>
      q.state.data?.some(({ scan }) => isActive(scan.status)) ? LIST_POLL_MS : false,
  });
}

/** Changes with a new scan, and whenever one or one of its tools finishes. */
export function watchScans(rows: ListedScan[]): Watch {
  const scans = rows.map((x) => x.scan);
  return {
    progress: `${scans[0]?.id ?? ""} ${scanProgress(scans)}`,
    poll: scans.some((x) => isActive(x.status)) && LIST_POLL_MS,
  };
}

/** Those with the newest scans first; the ones without scans last, by name. */
export function recentProjects(projects: Project[]): Project[] {
  const at = (p: Project) => (p.last_scan ? Date.parse(p.last_scan.created_at) : 0);
  return [...projects]
    .sort((x, y) => at(y) - at(x) || x.name.localeCompare(y.name))
    .slice(0, RECENT);
}
