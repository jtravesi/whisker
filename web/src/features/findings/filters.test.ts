import { describe, expect, it } from "vitest";

import { cleanQuery, filterParams, isFiltered, NO_FILTERS, parseFilters } from "./filters.ts";

describe("findings filters", () => {
  it("go to the URL and back", () => {
    const all = {
      project: null,
      q: "a%b & c",
      severity: "none",
      status: "all",
      category: "sca",
      tool: "trivy-sca",
      cwe: 1321,
      owasp: "A10",
      cvss: "9.0-10",
      scan: "5c1c2b1e-0000-4000-8000-0000000000c1",
      isNew: true,
      page: 2,
    } as const;
    const url = new URLSearchParams(filterParams(all)).toString();
    expect(parseFilters(new URLSearchParams(url))).toEqual(all);
    expect(filterParams(NO_FILTERS)).toEqual({});
    expect(parseFilters(new URLSearchParams())).toEqual(NO_FILTERS);
  });

  it("have a project on the page of all projects only", () => {
    const params = new URLSearchParams("project=acme-webshop&scan=x");
    expect(parseFilters(params, true)).toEqual({
      ...NO_FILTERS,
      project: "acme-webshop",
      scan: "x",
    });
    expect(parseFilters(params)).toEqual({ ...NO_FILTERS, scan: "x" });
    expect(filterParams(parseFilters(params, true))).toEqual({
      project: "acme-webshop",
      scan: "x",
    });
    // A scan belongs to a project.
    expect(parseFilters(new URLSearchParams("scan=x"), true)).toEqual(NO_FILTERS);
    expect(isFiltered(parseFilters(params, true))).toBe(true);
  });

  it("ignores values that are not valid", () => {
    const url =
      "severity=x&status=closed&category=__proto__&tool=zap&cwe=1e3&owasp=a01&cvss=&page=0&scan=";
    expect(parseFilters(new URLSearchParams(url))).toEqual(NO_FILTERS);
    expect(parseFilters(new URLSearchParams("cwe=2147483648&page=99999"))).toEqual(NO_FILTERS);
  });

  it("sends only text the API accepts", () => {
    expect(cleanQuery("  a\0b\ud800c ")).toBe("abc");
    expect(cleanQuery("é😀")).toBe("é😀");
    expect(cleanQuery("x".repeat(300))).toHaveLength(200);
  });

  it("tells a filtered list from the default one", () => {
    expect(isFiltered({ ...NO_FILTERS, page: 3, scan: "x" })).toBe(false);
    expect(isFiltered({ ...NO_FILTERS, status: "active" })).toBe(false);
    expect(isFiltered({ ...NO_FILTERS, status: "open" })).toBe(true);
    expect(isFiltered({ ...NO_FILTERS, status: "all", scan: "x" })).toBe(false);
    expect(isFiltered({ ...NO_FILTERS, status: "active", scan: "x" })).toBe(true);
    expect(isFiltered({ ...NO_FILTERS, status: "fixed" })).toBe(true);
    expect(isFiltered({ ...NO_FILTERS, isNew: true })).toBe(true);
  });
});
