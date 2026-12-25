// Vulnerability fixtures for component tests (shapes from docs/api/openapi.yaml).
import type { VulnerabilityList } from "../features/findings/api.ts";
import type { Vulnerability, VulnerabilityDetail } from "../features/findings/format.ts";
import { merge, SCAN_ID, type Overrides } from "./scans.ts";

export const FINDING_ID = "8d1c2b1e-0000-4000-8000-0000000000f1";

/** The scan that first found the fixtures, #9. */
export const FIRST_SCAN_ID = "5c1c2b1e-0000-4000-8000-0000000000c9";

let n = 0;

/** A SAST vulnerability; ids after the first are unique unless given. */
export function vulnerability(overrides: Overrides<Vulnerability> = {}): Vulnerability {
  const id = n === 0 ? FINDING_ID : `8d1c2b1e-0000-4000-8000-${String(n).padStart(12, "0")}`;
  n += 1;
  return merge<Vulnerability>(
    {
      id,
      status: "open",
      new: false,
      first_scan: { id: FIRST_SCAN_ID, number: 9 },
      last_scan: { id: SCAN_ID, number: 13 },
      category: "sast",
      tool: "opengrep",
      tool_version: "1.9.2",
      rule_id: "js.express.sqli.string-concat",
      title: "SQL injection in product sort parameter",
      description:
        "The sort query parameter is concatenated into an ORDER BY clause.\nAn attacker can inject SQL.",
      cwe: [89],
      owasp: { id: "A05:2025", name: "Injection" },
      cvss: {
        v3_1: {
          vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
          score: 9.8,
          estimated: false,
          adjusted: false,
        },
        v4_0: {
          vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
          score: 9.3,
          estimated: false,
          adjusted: false,
        },
      },
      severity: "critical",
      confidence: "high",
      location: {
        file: "src/routes/products.js",
        start_line: 42,
        start_column: 15,
        end_line: 42,
        end_column: 72,
        snippet: '  const sql = "SELECT id, name, price FROM products ORDER BY " + sort;\n',
      },
      found_as: [],
    },
    overrides,
  );
}

/** A dependency whose 4.0 score is estimated. */
export function dependencyVulnerability(overrides: Overrides<Vulnerability> = {}): Vulnerability {
  return vulnerability({
    category: "sca",
    tool: "trivy-sca",
    tool_version: "0.77.0",
    rule_id: "CVE-2020-8203",
    title: "Prototype pollution in lodash",
    description: "Prototype pollution in zipObjectDeep.",
    cwe: [1321],
    owasp: { id: "A03:2025", name: "Software Supply Chain Failures" },
    cvss: {
      v3_1: {
        vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H",
        score: 7.4,
        estimated: false,
        adjusted: false,
      },
      v4_0: {
        vector: "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:N/VI:H/VA:H/SC:N/SI:N/SA:N",
        score: 8.3,
        estimated: true,
        estimated_from: "other_version",
        adjusted: false,
      },
    },
    severity: "high",
    location: {
      file: "apps/shop/package-lock.json",
      dependency: {
        package: "lodash",
        installed_version: "4.17.15",
        fixed_version: "4.17.19",
        ecosystem: "npm",
      },
    },
    ...overrides,
  });
}

export function secretVulnerability(overrides: Overrides<Vulnerability> = {}): Vulnerability {
  return vulnerability({
    category: "secrets",
    tool: "trivy-secrets",
    tool_version: "0.77.0",
    rule_id: "github-pat",
    title: "Hard-coded secret: GitHub Personal Access Token",
    cwe: [798],
    owasp: { id: "A07:2025", name: "Authentication Failures" },
    location: {
      file: "config/storage/aws.js",
      start_line: 7,
      end_line: 7,
      secret: { type: "GitHub Personal Access Token" },
    },
    ...overrides,
  });
}

/** A finding of a black box scan, which has no file. */
export function targetVulnerability(overrides: Overrides<Vulnerability> = {}): Vulnerability {
  return vulnerability({
    category: "dast",
    tool: "zap",
    tool_version: "2.17.1",
    rule_id: "40012",
    title: "Cross-site scripting (reflected)",
    cwe: [79],
    location: {
      http: {
        method: "GET",
        url: "https://staging.example.com/products?sort=1",
        parameter: "sort",
      },
    },
    found_as: [{ signed_in: false }],
    ...overrides,
  });
}

/** What its page gets: one CVE for a dependency, and an occurrence per scan. */
export function detail(
  v: Vulnerability,
  overrides: Overrides<VulnerabilityDetail> = {},
): VulnerabilityDetail {
  const d = v.location.dependency;
  const occurrence = { tool: v.tool, new: false, location: v.location };
  return merge<VulnerabilityDetail>(
    {
      ...v,
      weaknesses: v.cwe.map((id) => ({ id, name: `Weakness ${id}` })),
      attack_patterns: [{ id: 66, name: "SQL Injection" }],
      advisories: d
        ? [
            {
              id: v.rule_id,
              cvss: v.cvss,
              severity: v.severity,
              ...(d.fixed_version ? { fixed_version: d.fixed_version } : {}),
            },
          ]
        : [],
      occurrences: [
        { ...occurrence, scan: v.last_scan },
        { ...occurrence, scan: v.first_scan },
      ],
      occurrences_total: 2,
      history: [{ kind: "found", at: "2026-12-10T09:00:00Z", scan: v.first_scan }],
      history_total: 1,
      texts: {
        version: 0,
        title: { text: v.title, original: v.title },
        description: { text: v.description, original: v.description },
        impact: { text: "", original: "" },
        remediation: { text: "", original: "" },
        reproduction: { text: "", original: "" },
      },
      adjustments: {},
    },
    overrides,
  );
}

/** A page of the list, with the counts and CWE IDs of all. */
export function vulnerabilityList(all: Vulnerability[], offset = 0): VulnerabilityList {
  const severities = { critical: 0, high: 0, medium: 0, low: 0, none: 0 };
  for (const v of all) severities[v.severity] += 1;
  return {
    vulnerabilities: all.slice(offset, offset + 50),
    total: all.length,
    severities,
    cwes: [...new Set(all.flatMap((v) => v.cwe))].sort((a, b) => a - b),
    found_as: [],
  };
}
