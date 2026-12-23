// The base metrics of CVSS 3.1 and 4.0, as FIRST names them (F-013). Scores
// are always calculated by the API.

import type { CvssVersion } from "../projects/format.ts";

export interface Metric {
  key: string;
  name: string;
  /** Letter and name of each value, in the order of the editor. */
  values: [string, string][];
}

const metric = (key: string, name: string, ...values: [string, string][]): Metric => ({
  key,
  name,
  values,
});

const VECTOR: [string, string][] = [
  ["N", "Network"],
  ["A", "Adjacent"],
  ["L", "Local"],
  ["P", "Physical"],
];
const COMPLEXITY: [string, string][] = [
  ["L", "Low"],
  ["H", "High"],
];
const PRIVILEGES: [string, string][] = [
  ["N", "None"],
  ["L", "Low"],
  ["H", "High"],
];
const IMPACT: [string, string][] = [
  ["H", "High"],
  ["L", "Low"],
  ["N", "None"],
];

/** In the order of the vector. */
export const METRICS: Record<CvssVersion, Metric[]> = {
  "3.1": [
    metric("AV", "Attack vector", ...VECTOR),
    metric("AC", "Attack complexity", ...COMPLEXITY),
    metric("PR", "Privileges required", ...PRIVILEGES),
    metric("UI", "User interaction", ["N", "None"], ["R", "Required"]),
    metric("S", "Scope", ["U", "Unchanged"], ["C", "Changed"]),
    metric("C", "Confidentiality", ...IMPACT),
    metric("I", "Integrity", ...IMPACT),
    metric("A", "Availability", ...IMPACT),
  ],
  "4.0": [
    metric("AV", "Attack vector", ...VECTOR),
    metric("AC", "Attack complexity", ...COMPLEXITY),
    metric("AT", "Attack requirements", ["N", "None"], ["P", "Present"]),
    metric("PR", "Privileges required", ...PRIVILEGES),
    metric("UI", "User interaction", ["N", "None"], ["P", "Passive"], ["A", "Active"]),
    metric("VC", "Confidentiality (vulnerable system)", ...IMPACT),
    metric("VI", "Integrity (vulnerable system)", ...IMPACT),
    metric("VA", "Availability (vulnerable system)", ...IMPACT),
    metric("SC", "Confidentiality (subsequent)", ...IMPACT),
    metric("SI", "Integrity (subsequent)", ...IMPACT),
    metric("SA", "Availability (subsequent)", ...IMPACT),
  ],
};

export type Values = Record<string, string>;

/** {AV: "N", …} of a vector. */
export function parseVector(vector: string): Values {
  return Object.fromEntries(
    vector
      .split("/")
      .slice(1)
      .map((x) => x.split(":", 2) as [string, string]),
  );
}

/** The vector of these values, or null when a metric has none. */
export function buildVector(version: CvssVersion, values: Values): string | null {
  const parts = METRICS[version].map(({ key }) => values[key] && `${key}:${values[key]}`);
  return parts.every(Boolean) ? [`CVSS:${version}`, ...parts].join("/") : null;
}

/**
 * The vector with only the metrics that these values change, as in
 * "CVSS:4.0/…/PR:N/…" (design: FindingDialogs), or whole when they change none.
 */
export function changedMetrics(vector: string, values: Values): string {
  const [version = "", ...parts] = vector.split("/");
  const out = [version];
  for (const part of parts) {
    const [key = "", value] = part.split(":");
    if (values[key] !== value) out.push(part);
    else if (out.at(-1) !== "…") out.push("…");
  }
  return out.length === 2 && out[1] === "…" ? vector : out.join("/");
}
