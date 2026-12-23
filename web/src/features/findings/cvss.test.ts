import { describe, expect, it } from "vitest";

import { buildVector, changedMetrics, METRICS, parseVector } from "./cvss.ts";

const V40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
const V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";

describe("CVSS vectors", () => {
  it("reads a vector and writes the same one", () => {
    expect(buildVector("4.0", parseVector(V40))).toBe(V40);
    expect(buildVector("3.1", parseVector(V31))).toBe(V31);
    expect(buildVector("3.1", {})).toBeNull();
    expect(buildVector("4.0", { ...parseVector(V40), SA: "" })).toBeNull();
  });

  it("has every base metric once, each value with its own letter", () => {
    expect(METRICS["3.1"].map((m) => m.key).join(" ")).toBe("AV AC PR UI S C I A");
    expect(METRICS["4.0"].map((m) => m.key).join(" ")).toBe("AV AC AT PR UI VC VI VA SC SI SA");
    for (const m of [...METRICS["3.1"], ...METRICS["4.0"]]) {
      expect(new Set(m.values.map(([v]) => v)).size).toBe(m.values.length);
    }
  });

  it("shortens a vector to what changes", () => {
    const with_ = (x: object) => changedMetrics(V40, { ...parseVector(V40), ...x });
    expect(with_({})).toBe(V40);
    expect(with_({ PR: "L" })).toBe("CVSS:4.0/…/PR:N/…");
    expect(with_({ AV: "L", AC: "H", SA: "H" })).toBe("CVSS:4.0/AV:N/AC:L/…/SA:N");
  });
});
