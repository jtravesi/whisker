// Types, labels and formatting shared by the findings screens (designs:
// Findings and FindingDetail; ProjectsStates). Behaviour: docs/specs.md,
// F-004, F-011 and F-013. Every text here comes from a scanner or
// the scanned code: it is rendered as text, never as HTML (SEC-16).

import type { components } from "../../api/schema.gen.ts";
import type { CvssVersion, Project } from "../projects/format.ts";
import { formatDate } from "../projects/format.ts";
import { TOOLS } from "../scans/format.ts";

export type Vulnerability = components["schemas"]["Vulnerability"];
export type VulnerabilityDetail = components["schemas"]["VulnerabilityDetail"];
export type HistoryEntry = components["schemas"]["HistoryEntry"];
export type VulnerabilityStatus = components["schemas"]["VulnerabilityStatus"];
export type Advisory = components["schemas"]["Advisory"];
export type SeverityCounts = components["schemas"]["SeverityCounts"];
export type FindingLocation = components["schemas"]["FindingLocation"];
export type Severity = components["schemas"]["Severity"];
export type Confidence = components["schemas"]["Confidence"];
export type OpenFindings = components["schemas"]["ProjectOpenFindings"];

/** Router state of a finding's page: the query string of the list it was opened from. */
export interface FromList {
  search: string;
  /** That list was the one of all projects. */
  all: boolean;
}

export const PAGE_SIZE = 50;

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  none: "None",
};

/** The projects list counts, most severe first (design: ProjectsStates). */
export const COUNTED: { key: "critical" | "high" | "medium" | "low"; letter: string }[] = [
  { key: "critical", letter: "C" },
  { key: "high", letter: "H" },
  { key: "medium", letter: "M" },
  { key: "low", letter: "L" },
];

export const CONFIDENCE_LABELS: Record<Confidence, string> = {
  high: "High",
  medium: "Medium",
  low: "Low",
};

export const STATUS_LABELS: Record<VulnerabilityStatus, string> = {
  open: "Open",
  confirmed: "Confirmed",
  "false-positive": "False positive",
  "accepted-risk": "Accepted risk",
  fixed: "Fixed",
};

/** The texts reports show, in the order of the page (F-012). */
export type TextField = Exclude<keyof components["schemas"]["ReportTexts"], "version">;
export const TEXT_LABELS: Record<TextField, string> = {
  title: "Title",
  description: "Description",
  impact: "Impact",
  remediation: "Remediation",
  reproduction: "Reproduction steps",
};
export const TEXT_FIELDS = Object.keys(TEXT_LABELS) as TextField[];
/** The API's limits. */
export const TITLE_MAX = 200;
export const TEXT_MAX = 10_000;

/** The API's limit for a comment, and when its counter shows. */
export const COMMENT_MAX = 2000;
export const COMMENT_COUNTER_FROM = 1800;

/** "Today, 09:40", "Yesterday, 18:02" or "18 Mar 2027", local time (design: FindingDetail). */
export function formatWhen(iso: string, now = new Date()): string {
  const d = new Date(iso);
  const time = [d.getHours(), d.getMinutes()].map((x) => String(x).padStart(2, "0")).join(":");
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (d.toDateString() === now.toDateString()) return `Today, ${time}`;
  if (d.toDateString() === yesterday.toDateString()) return `Yesterday, ${time}`;
  return formatDate(iso);
}

/** The Status filter; active is what is still to be solved. */
export const CATEGORY_LABELS: Record<Vulnerability["category"], string> = {
  sast: "SAST",
  sca: "SCA",
  secrets: "Secrets",
  dast: "DAST",
};

/** OWASP Top 10:2025. */
export const OWASP_NAMES: Record<components["schemas"]["OWASPCode"], string> = {
  A01: "Broken Access Control",
  A02: "Security Misconfiguration",
  A03: "Software Supply Chain Failures",
  A04: "Cryptographic Failures",
  A05: "Injection",
  A06: "Insecure Design",
  A07: "Authentication Failures",
  A08: "Software or Data Integrity Failures",
  A09: "Security Logging and Alerting Failures",
  A10: "Mishandling of Exceptional Conditions",
};

/** The score ranges of the CVSS filter. */
export const CVSS_LABELS: Record<components["schemas"]["CVSSRange"], string> = {
  "9.0-10": "9.0–10",
  "7.0-8.9": "7.0–8.9",
  "4.0-6.9": "4.0–6.9",
  "0.1-3.9": "0.1–3.9",
};

/** "SAST · Opengrep": the finding's category and tool. */
export function toolLine(f: Pick<Vulnerability, "category" | "tool">): string {
  return `${CATEGORY_LABELS[f.category]} · ${TOOLS[f.tool].name}`;
}

export type FoundAs = components["schemas"]["FoundAs"];

const NOBODY = "Without signing in";

/** Who a scan was: "Without signing in", or the name of a test user. */
export const foundAsLabel = (x: FoundAs): string =>
  x.signed_in ? (x.test_user ?? "Test user") : NOBODY;

/** The same as the API's filter takes it. */
export const foundAsValue = (x: FoundAs): string =>
  x.signed_in ? `user:${x.test_user ?? ""}` : "nobody";

/** The label of a value of the filter. */
export const foundAsText = (value: string): string =>
  value === "nobody" ? NOBODY : value.slice("user:".length);

export function cweLabel(id: number): string {
  return `CWE-${id}`;
}

/** "A05" from "A05:2025". */
export function owaspCode(id: string): string {
  return id.split(":")[0] ?? id;
}

/** "A05 Injection" (design: Findings, CWE / OWASP column). */
export function owaspShort(owasp: NonNullable<Vulnerability["owasp"]>): string {
  return `${owaspCode(owasp.id)} ${owasp.name}`.trim();
}

/**
 * "src/routes/products.js:42", "lodash@4.17.15" for a dependency, or
 * "GET https://shop.example.com/products" for a finding in a target.
 */
export function locationText(f: Pick<Vulnerability, "location">): string {
  const { file = "", start_line, dependency: d, http } = f.location;
  if (http) return `${http.method} ${http.url}`;
  if (d) return `${d.package}@${d.installed_version}`;
  return start_line === undefined ? file : `${file}:${start_line}`;
}

/** "config/aws.js:7", or "certs/server.pem:1–27" for a secret of several lines. */
export function secretPlace(l: FindingLocation): string {
  const range = l.end_line === l.start_line ? "" : `–${l.end_line}`;
  return `${l.file ?? ""}:${l.start_line}${range}`;
}

/** "line 42 · columns 15–72", "line 42" or "lines 42–45" (design: FindingDetail). */
export function linesText(l: FindingLocation): string {
  if (l.start_line === undefined) return "";
  if (l.start_line !== l.end_line) return `lines ${l.start_line}–${l.end_line}`;
  if (l.start_column === undefined) return `line ${l.start_line}`;
  if (l.start_column === l.end_column) return `line ${l.start_line} · column ${l.start_column}`;
  return `line ${l.start_line} · columns ${l.start_column}–${l.end_column}`;
}

export interface ShownScore {
  version: CvssVersion;
  vector: string;
  score: number;
  estimated: boolean;
  adjusted: boolean;
  /** What an estimated score derives from. */
  basis: CvssVersion | "severity";
}

/** The score in the project's CVSS version, and the other one. */
export function scores(f: Pick<Vulnerability, "cvss">, version: Project["cvss_version"]) {
  const { v3_1, v4_0 } = f.cvss;
  const v31: ShownScore = {
    version: "3.1",
    ...v3_1,
    basis: v3_1.estimated_from === "published_severity" ? "severity" : "4.0",
  };
  const v40: ShownScore = {
    version: "4.0",
    ...v4_0,
    basis: v4_0.estimated_from === "published_severity" ? "severity" : "3.1",
  };
  return version === "3.1" ? { shown: v31, other: v40 } : { shown: v40, other: v31 };
}

/** CVSS scores always have one decimal: "9.0", not "9". */
export function formatScore(score: number): string {
  return score.toFixed(1);
}

/** The rating of a score, as the API computes severity (findings.Rating). */
export function rating(score: number): Severity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "none";
}

export interface CodeLine {
  n: number;
  text: string;
  /** The tool matched it; the others are around. */
  hit: boolean;
  /** Its text is not kept, because it has a secret. */
  hidden: boolean;
}

/** The snippet's lines and those around it, with their numbers in the file. */
export function snippetLines(l: FindingLocation): CodeLine[] {
  const first = l.start_line;
  const text = l.snippet?.replace(/\r?\n$/, "");
  if (!text || first === undefined) return [];
  const { before = [], after = [], hidden_lines = [] } = l.context ?? {};
  const around = (lines: string[], from: number) =>
    lines.map((line, i) => ({
      n: from + i,
      text: line,
      hit: false,
      hidden: hidden_lines.includes(from + i),
    }));
  return [
    ...around(before, first - before.length),
    ...text
      .split(/\r?\n/)
      .map((line, i) => ({ n: first + i, text: line, hit: true, hidden: false })),
    // A long match is cut, so its lines may end before the finding does.
    ...around(after, (l.end_line ?? first) + 1),
  ];
}
