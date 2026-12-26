// The findings list's filters, kept in the URL so a filtered list can be
// reloaded and shared (docs/specs.md, F-011, filters and search).

import type { components } from "../../api/schema.gen.ts";
import { MODE_LABELS, TOOLS } from "../scans/format.ts";
import {
  CATEGORY_LABELS,
  CVSS_LABELS,
  OWASP_NAMES,
  SEVERITY_LABELS,
  STATUS_LABELS,
} from "./format.ts";

type Schemas = components["schemas"];
type Status = Schemas["VulnerabilityStatus"];

/** Null or no values: not filtered. Values are in the order of the filter's list. */
export interface Filters {
  /** A project's name, on the page of all projects only. */
  project: string | null;
  q: string;
  severity: readonly Schemas["Severity"][];
  /** Null: the default, open and confirmed, or every status with a scan. */
  status: readonly Status[] | null;
  category: readonly Schemas["FindingCategory"][];
  tool: readonly Schemas["ScanTool"][];
  mode: readonly Schemas["ScanMode"][];
  /** Who found it: values of foundAsValue. In a project's list only. */
  foundAs: readonly string[];
  cwe: readonly number[];
  owasp: readonly Schemas["OWASPCode"][];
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
export const MAX_CWES = 50;
export const MAX_FOUND_AS = 50;

/** What is still to be solved. */
const ACTIVE: readonly Status[] = ["open", "confirmed"];

export const NO_FILTERS: Filters = {
  project: null,
  q: "",
  severity: [],
  status: null,
  category: [],
  tool: [],
  mode: [],
  foundAs: [],
  cwe: [],
  owasp: [],
  cvss: null,
  scan: null,
  isNew: false,
  page: 0,
};

/** The value when it is one of the keys of labels. */
function oneOf<K extends string>(value: string | null, labels: Record<K, unknown>): K | null {
  return value !== null && Object.hasOwn(labels, value) ? (value as K) : null;
}

export function keysOf<K extends string>(labels: Record<K, unknown>): K[] {
  return Object.keys(labels) as K[];
}

/** The values that are keys of labels, once each and in their order. */
function manyOf<K extends string>(values: string[], labels: Record<K, unknown>): K[] {
  return keysOf(labels).filter((key) => values.includes(key));
}

/** "all" is every status, and "active" is what links had before several could be chosen. */
function parseStatus(values: string[]): readonly Status[] | null {
  if (values.includes("all")) return [];
  const chosen = manyOf(values.includes("active") ? [...values, ...ACTIVE] : values, STATUS_LABELS);
  return chosen.length ? chosen : null;
}

function parseCwes(values: string[]): number[] {
  const ids = values.map((v) => positive(v, MAX_CWE)).filter((id) => id !== null);
  return [...new Set(ids)].slice(0, MAX_CWES).sort((x, y) => x - y);
}

/** "nobody" or "user:" and a name of up to 64 characters. */
function parseFoundAs(values: string[]): string[] {
  const valid = values.filter((v) => v === "nobody" || /^user:[^\0]{1,64}$/u.test(v));
  return [...new Set(valid)].slice(0, MAX_FOUND_AS);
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
    severity: manyOf(params.getAll("severity"), SEVERITY_LABELS),
    status: parseStatus(params.getAll("status")),
    category: manyOf(params.getAll("category"), CATEGORY_LABELS),
    tool: manyOf(params.getAll("tool"), TOOLS),
    mode: manyOf(params.getAll("mode"), MODE_LABELS),
    foundAs: all ? [] : parseFoundAs(params.getAll("found_as")),
    cwe: parseCwes(params.getAll("cwe")),
    owasp: manyOf(params.getAll("owasp"), OWASP_NAMES),
    cvss: oneOf(params.get("cvss"), CVSS_LABELS),
    scan: ((!all || project) && params.get("scan")) || null,
    isNew: params.get("new") === "true",
    page: (positive(params.get("page"), MAX_PAGE) ?? 1) - 1,
  };
}

/** The URL's parameters: only what is set, a filter with several values once for each. */
export function filterParams(f: Filters): [string, string][] {
  const values: Record<string, readonly (string | number)[]> = {
    project: f.project ? [f.project] : [],
    q: f.q ? [f.q] : [],
    severity: f.severity,
    status: f.status?.length === 0 ? ["all"] : (f.status ?? []),
    category: f.category,
    tool: f.tool,
    mode: f.mode,
    found_as: f.foundAs,
    owasp: f.owasp,
    cvss: f.cvss ? [f.cvss] : [],
    scan: f.scan ? [f.scan] : [],
    cwe: f.cwe,
    new: f.isNew ? ["true"] : [],
    page: f.page > 0 ? [f.page + 1] : [],
  };
  return Object.entries(values).flatMap(([key, of]) =>
    of.map((value): [string, string] => [key, String(value)]),
  );
}

/** The statuses checked in the filter: none is every status. */
export function shownStatus(f: Filters): readonly Status[] {
  return f.status ?? (f.scan === null ? ACTIVE : []);
}

/** The Status filter with these statuses checked. The usual ones are no choice. */
export function chooseStatus(f: Filters, status: readonly Status[]): Filters["status"] {
  const usual = shownStatus({ ...f, status: null });
  return status.join() === usual.join() ? null : status;
}

/** Whether anything but the scan narrows the list. */
export function isFiltered(f: Filters): boolean {
  const status = chooseStatus(f, shownStatus(f));
  return filterParams({ ...f, scan: null, page: 0, status }).length > 0;
}
