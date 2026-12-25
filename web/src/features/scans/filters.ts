// The filters of the scan lists, kept in the URL so a filtered list can be
// reloaded and shared (docs/specs.md, F-011, dashboard and scan history).

import { STATUS_LABELS, type ScanMode, type ScanStatus } from "./format.ts";

/** Null or no values: not filtered. */
export interface ScanFilters {
  /** A project's name, on the page of all projects only. */
  project: string | null;
  status: readonly ScanStatus[];
  mode: readonly ScanMode[];
  /** A user's id. */
  launchedBy: string | null;
  /** From 0; the URL counts from 1. */
  page: number;
}

export const NO_SCAN_FILTERS: ScanFilters = {
  project: null,
  status: [],
  mode: [],
  launchedBy: null,
  page: 0,
};

/** The API's limit. */
const MAX_PAGE = 2000;
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

export const SCAN_STATUSES = Object.keys(STATUS_LABELS) as ScanStatus[];
/** Without gray box until it can be launched. */
export const SCAN_MODES: readonly ScanMode[] = ["sast", "black_box"];

/** Reads the URL. Values that are not valid are ignored. */
export function parseScanFilters(params: URLSearchParams, all = false): ScanFilters {
  const by = params.get("launched_by") ?? "";
  const page = params.get("page") ?? "";
  return {
    project: (all && params.get("project")) || null,
    status: SCAN_STATUSES.filter((x) => params.getAll("status").includes(x)),
    mode: SCAN_MODES.filter((x) => params.getAll("mode").includes(x)),
    launchedBy: UUID.test(by) ? by.toLowerCase() : null,
    page: /^[1-9]\d*$/.test(page) && Number(page) <= MAX_PAGE ? Number(page) - 1 : 0,
  };
}

/** The URL's parameters: only what is set, Status and Mode once for each value. */
export function scanFilterParams(f: ScanFilters): [string, string][] {
  return [
    ...(f.project ? [["project", f.project] as [string, string]] : []),
    ...f.status.map((x): [string, string] => ["status", x]),
    ...f.mode.map((x): [string, string] => ["mode", x]),
    ...(f.launchedBy ? [["launched_by", f.launchedBy] as [string, string]] : []),
    ...(f.page > 0 ? [["page", String(f.page + 1)] as [string, string]] : []),
  ];
}

export function hasScanFilters(f: ScanFilters): boolean {
  return scanFilterParams({ ...f, page: 0 }).length > 0;
}
