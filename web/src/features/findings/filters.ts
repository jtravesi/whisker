// The findings list's filters, kept in the URL so a filtered list can be
// reloaded and shared (docs/specs.md, F-011, filters and search).

import type { components } from "../../api/schema.gen.ts";
import { TOOLS } from "../scans/format.ts";
import {
  CATEGORY_LABELS,
  CVSS_LABELS,
  OWASP_NAMES,
  SEVERITY_LABELS,
  STATUS_LABELS,
  type VulnerabilityStatus,
} from "./format.ts";

type Schemas = components["schemas"];

/** Null: not filtered. */
export interface Filters {
  /** A project's name, on the page of all projects only. */
  project: string | null;
  q: string;
  severity: Schemas["Severity"] | null;
  /** Null: the default, open ones, or every status with a scan. */
  status: VulnerabilityStatus | "all" | null;
  category: Schemas["FindingCategory"] | null;
  tool: Schemas["ScanTool"] | null;
  cwe: number | null;
  owasp: Schemas["OWASPCode"] | null;
  cvss: Schemas["CVSSRange"] | null;
  scan: string | null;
  isNew: boolean;
  /** From 0; the URL counts from 1. */
  page: number;
}

/** The API's limits. */
export const MAX_QUERY = 200;
const MAX_PAGE = 2000;
const MAX_CWE = 2 ** 31 - 1;

export const NO_FILTERS: Filters = {
  project: null,
  q: "",
  severity: null,
  status: null,
  category: null,
  tool: null,
  cwe: null,
  owasp: null,
  cvss: null,
  scan: null,
  isNew: false,
  page: 0,
};

/** The value when it is one of the keys of labels. */
function oneOf<K extends string>(value: string | null, labels: Record<K, unknown>): K | null {
  return value !== null && Object.hasOwn(labels, value) ? (value as K) : null;
}

function positive(value: string | null, max: number): number | null {
  return value !== null && /^[1-9]\d*$/.test(value) && Number(value) <= max ? Number(value) : null;
}

/** Text the API accepts: no NUL, and no lone surrogates, which are not UTF-8. */
export function cleanQuery(text: string): string {
  return Array.from(text.replaceAll("\0", ""))
    .filter((c) => !/^[\uD800-\uDFFF]$/.test(c))
    .slice(0, MAX_QUERY)
    .join("")
    .trim();
}

/**
 * Reads the URL. Values that are not valid are ignored. With all, it is that
 * of the page of all projects, where a scan needs its project.
 */
export function parseFilters(params: URLSearchParams, all = false): Filters {
  const project = (all && params.get("project")) || null;
  return {
    project,
    q: cleanQuery(params.get("q") ?? ""),
    severity: oneOf(params.get("severity"), SEVERITY_LABELS),
    status: oneOf(params.get("status"), { ...STATUS_LABELS, all: "" }),
    category: oneOf(params.get("category"), CATEGORY_LABELS),
    tool: oneOf(params.get("tool"), TOOLS),
    cwe: positive(params.get("cwe"), MAX_CWE),
    owasp: oneOf(params.get("owasp"), OWASP_NAMES),
    cvss: oneOf(params.get("cvss"), CVSS_LABELS),
    scan: ((!all || project) && params.get("scan")) || null,
    isNew: params.get("new") === "true",
    page: (positive(params.get("page"), MAX_PAGE) ?? 1) - 1,
  };
}

/** The URL's parameters: only what is set. */
export function filterParams(f: Filters): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of [
    "project",
    "q",
    "severity",
    "status",
    "category",
    "tool",
    "owasp",
    "cvss",
    "scan",
  ] as const) {
    const value = f[key];
    if (value) out[key] = value;
  }
  if (f.cwe !== null) out.cwe = String(f.cwe);
  if (f.isNew) out.new = "true";
  if (f.page > 0) out.page = String(f.page + 1);
  return out;
}

/** The status shown when none is chosen. */
export function shownStatus(f: Filters): VulnerabilityStatus | "all" {
  return f.status ?? (f.scan === null ? "open" : "all");
}

/** Whether anything but the scan narrows the list. */
export function isFiltered(f: Filters): boolean {
  const usual = shownStatus({ ...f, status: null });
  const rest = { ...f, scan: null, page: 0, status: shownStatus(f) === usual ? null : f.status };
  return Object.keys(filterParams(rest)).length > 0;
}
