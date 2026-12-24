// Queries for the target screens (F-002). The API decides what each role
// may see and change.

import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api/client.ts";
import type { components } from "../../api/schema.gen.ts";
import type { Authorisation, PrivateAddress, Target } from "./format.ts";

export type PrivateAddressList = components["schemas"]["PrivateAddressList"];

/** The state of the navigation from the form to the target it saved. */
export const SAVED = { saved: true };

export const justSaved = (state: unknown) =>
  typeof state === "object" && state !== null && "saved" in state;

const TARGETS_KEY = ["targets"] as const;
const ADDRESSES_KEY = ["private-addresses"] as const;

/** Rows of a page of each list of private addresses, as the API sends them. */
export const ADDRESSES_PAGE = 200;

export function useTargets(projectId: string) {
  return useQuery({
    queryKey: [...TARGETS_KEY, projectId],
    queryFn: async (): Promise<Target[]> => {
      const { data, response } = await api.GET("/api/v1/projects/{projectId}/targets", {
        params: { path: { projectId } },
      });
      if (!data) throw new Error(`GET targets failed: ${response.status}`);
      return data.targets;
    },
  });
}

/** A target, or null when it does not exist. */
export function useTarget(projectId: string, targetId: string) {
  return useQuery({
    queryKey: [...TARGETS_KEY, projectId, targetId],
    queryFn: () => getTarget(projectId, targetId),
  });
}

export async function getTarget(projectId: string, targetId: string): Promise<Target | null> {
  const { data, response } = await api.GET("/api/v1/projects/{projectId}/targets/{targetId}", {
    params: { path: { projectId, targetId } },
  });
  if (data) return data;
  // 400: what the URL has is not an id.
  if (response.status === 404 || response.status === 400) return null;
  throw new Error(`GET target failed: ${response.status}`);
}

/** Every authorisation of a target, newest first. */
export function useAuthorisations(projectId: string, targetId: string) {
  return useQuery({
    queryKey: [...TARGETS_KEY, projectId, targetId, "authorisations"],
    queryFn: async (): Promise<Authorisation[]> => {
      const { data, response } = await api.GET(
        "/api/v1/projects/{projectId}/targets/{targetId}/authorisations",
        { params: { path: { projectId, targetId } } },
      );
      if (!data) throw new Error(`GET authorisations failed: ${response.status}`);
      return data.authorisations;
    },
  });
}

/**
 * A page of the private addresses of every project, admins only. The first
 * one also gives the count in the sidebar, the tab and the Dashboard. It is
 * read again when one of them opens or the window gets the focus, not on a
 * timer: that would keep an idle session alive (SEC-23).
 */
export function usePrivateAddresses(page = 0, enabled = true) {
  return useQuery({
    queryKey: [...ADDRESSES_KEY, page],
    queryFn: async (): Promise<PrivateAddressList> => {
      const { data, response } = await api.GET("/api/v1/private-addresses", {
        params: { query: page ? { offset: page * ADDRESSES_PAGE } : {} },
      });
      if (!data) throw new Error(`GET /private-addresses failed: ${response.status}`);
      return data;
    },
    enabled,
    placeholderData: keepPreviousData,
  });
}

/** The addresses of a target that wait for an admin, admins only. */
export function useWaitingAddresses(targetId: string) {
  return useQuery({
    queryKey: [...ADDRESSES_KEY, "target", targetId],
    queryFn: async (): Promise<PrivateAddress[]> => {
      const { data, response } = await api.GET("/api/v1/private-addresses", {
        params: { query: { target_id: targetId } },
      });
      if (!data) throw new Error(`GET /private-addresses failed: ${response.status}`);
      return data.pending;
    },
    // Never those of an earlier visit: the dialog would leave the new ones out.
    gcTime: 0,
  });
}

/** Refreshes targets and private addresses: a change to one can change the other. */
export function useRefreshTargets() {
  const qc = useQueryClient();
  return () =>
    Promise.all([
      qc.invalidateQueries({ queryKey: TARGETS_KEY }),
      qc.invalidateQueries({ queryKey: ADDRESSES_KEY }),
    ]);
}
