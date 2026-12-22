// Finding fixtures for component tests (shapes from docs/api/openapi.yaml).
import type { Finding } from "../features/findings/format.ts";
import { merge, SCAN_ID, type Overrides } from "./scans.ts";

export const FINDING_ID = "8d1c2b1e-0000-4000-8000-0000000000f1";

let n = 0;

/** A SAST finding; ids after the first are unique unless given. */
export function finding(overrides: Overrides<Finding> = {}): Finding {
  const id = n === 0 ? FINDING_ID : `8d1c2b1e-0000-4000-8000-${String(n).padStart(12, "0")}`;
  n += 1;
  return merge<Finding>(
    {
      id,
      scan_id: SCAN_ID,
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
        },
        v4_0: {
          vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
          score: 9.3,
          estimated: false,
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
      created_at: "2026-12-19T18:08:00Z",
    },
    overrides,
  );
}
