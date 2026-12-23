// Queries for the project screens. The API is the authority on access:
// these only read what the caller may see (F-002, SEC-30/31).

import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";

import { api } from "../../api/client.ts";
import { SEARCH_MIN, type Member, type MemberUser, type Project } from "./format.ts";

export type Status = "active" | "archived" | "all";

/** Prefix of every project query: invalidating it refreshes them all. */
export const PROJECTS_KEY = ["projects"] as const;

/** The scans a screen lists next to figures that depend on them. */
export interface Watch {
  /** Changes when they do: read again. */
  progress: string;
  /** How often to read again meanwhile, while one is queued or running. */
  poll: number | false;
}

/** With watch, it keeps up with the scans. */
export function useProjects(status: Status, watch?: Watch) {
  return useQuery({
    queryKey: [...PROJECTS_KEY, "list", status, ...(watch ? [watch.progress] : [])],
    queryFn: async (): Promise<Project[]> => {
      const { data, response } = await api.GET("/api/v1/projects", {
        params: { query: { status } },
      });
      if (!data) throw new Error(`GET /projects failed: ${response.status}`);
      return data.projects;
    },
    placeholderData: keepPreviousData,
    refetchInterval: watch?.poll ?? false,
  });
}

/**
 * The project behind a /projects/<name>/… URL, or null when the caller
 * cannot see a project with that name (the API does not tell the two apart).
 */
export function useProjectByName(name: string) {
  return useQuery({
    queryKey: [...PROJECTS_KEY, "byName", name],
    queryFn: async (): Promise<Project | null> => {
      const { data, response } = await api.GET("/api/v1/projects", {
        params: { query: { status: "all", name } },
      });
      if (!data) throw new Error(`GET /projects failed: ${response.status}`);
      return data.projects.find((p) => p.name === name) ?? null;
    },
  });
}

export function membersKey(projectId: string) {
  return [...PROJECTS_KEY, projectId, "members"] as const;
}

export function useMembers(projectId: string) {
  return useQuery({
    queryKey: membersKey(projectId),
    queryFn: async (): Promise<Member[]> => {
      const { data, response } = await api.GET("/api/v1/projects/{projectId}/members", {
        params: { path: { projectId } },
      });
      if (!data) throw new Error(`GET members failed: ${response.status}`);
      return data.members;
    },
    placeholderData: keepPreviousData,
  });
}

/** value, once it has stopped changing for ms. */
export function useDebounced<T>(value: T, ms = 250): T {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setSettled(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return settled;
}

/**
 * Users a Manager can add (Add member search): active non-members matching
 * q, at most 10, plus the number of matches. Only runs from 2 characters.
 */
export function useCandidates(projectId: string, q: string) {
  const query = useDebounced(q.trim());
  return useQuery({
    queryKey: [...PROJECTS_KEY, projectId, "candidates", query],
    queryFn: async (): Promise<{ users: MemberUser[]; total: number }> => {
      const { data, response } = await api.GET("/api/v1/projects/{projectId}/member-candidates", {
        params: { path: { projectId }, query: { q: query } },
      });
      if (!data) throw new Error(`GET member-candidates failed: ${response.status}`);
      return data;
    },
    enabled: [...query].length >= SEARCH_MIN,
    placeholderData: keepPreviousData,
  });
}

/** Refreshes every project query after a change. */
export function useRefreshProjects() {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: PROJECTS_KEY });
}
