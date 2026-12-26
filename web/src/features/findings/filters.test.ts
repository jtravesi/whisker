import { describe, expect, it } from "vitest";

import {
  chooseStatus,
  cleanQuery,
  filterParams,
  isFiltered,
  NO_FILTERS,
  parseFilters,
  shownStatus,
  type Filters,
} from "./filters.ts";

const parse = (search: string) => parseFilters(new URLSearchParams(search));

describe("findings filters", () => {
  it("go to the URL and back", () => {
    const all: Filters = {
      project: null,
      q: "a%b & c",
      severity: ["critical", "none"],
      status: ["open", "fixed"],
      category: ["sast", "secrets"],
      tool: ["opengrep", "trivy-sca"],
      mode: ["black_box", "gray_box"],
      foundAs: ["user:Ana & Co", "nobody"],
      cwe: [79, 1321],
      owasp: ["A01", "A10"],
      cvss: "9.0-10",
      scan: "5c1c2b1e-0000-4000-8000-0000000000c1",
      isNew: true,
      page: 2,
    };
    const url = new URLSearchParams(filterParams(all)).toString();
    expect(parseFilters(new URLSearchParams(url))).toEqual(all);
    expect(url).toContain("severity=critical&severity=none&status=open&status=fixed&");
    expect(parse("status=all")).toEqual({ ...NO_FILTERS, status: [] });
    expect(filterParams({ ...NO_FILTERS, status: [] })).toEqual([["status", "all"]]);
    expect(filterParams(NO_FILTERS)).toEqual([]);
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
    expect(filterParams(parseFilters(params, true))).toEqual([
      ["project", "acme-webshop"],
      ["scan", "x"],
    ]);
    // A scan belongs to a project.
    expect(parseFilters(new URLSearchParams("scan=x"), true)).toEqual(NO_FILTERS);
    expect(isFiltered(parseFilters(params, true))).toBe(true);
  });

  it("ignores values that are not valid", () => {
    const url =
      "severity=x&status=closed&category=__proto__&tool=nuclei&cwe=1e3&owasp=a01&cvss=&page=0&scan=";
    expect(parseFilters(new URLSearchParams(url))).toEqual(NO_FILTERS);
    expect(parseFilters(new URLSearchParams("cwe=2147483648&page=99999"))).toEqual(NO_FILTERS);
    // The valid values of the same filter still apply, once each and in the list's order.
    expect(
      parse("severity=low&severity=x&severity=high&severity=low&status=closed&status=fixed"),
    ).toEqual({ ...NO_FILTERS, severity: ["high", "low"], status: ["fixed"] });
    expect(parse("cwe=89&cwe=0&cwe=79&cwe=89").cwe).toEqual([79, 89]);
  });

  it("takes who found them in a project's list only", () => {
    const search = `found_as=nobody&found_as=user:Admin&found_as=nobody&found_as=Admin&found_as=user:&found_as=user:${"a".repeat(65)}`;
    expect(parse(search).foundAs).toEqual(["nobody", "user:Admin"]);
    expect(parseFilters(new URLSearchParams(search), true).foundAs).toEqual([]);
    expect(isFiltered(parse(search))).toBe(true);
  });

  it("takes no more CWEs than the API", () => {
    const many = Array.from({ length: 60 }, (_, i) => `cwe=${i + 1}`).join("&");
    expect(parse(many).cwe).toHaveLength(50);
  });

  it("keeps links made when a filter had one value", () => {
    expect(parse("severity=high&category=sca&cwe=79&status=fixed")).toEqual({
      ...NO_FILTERS,
      severity: ["high"],
      category: ["sca"],
      cwe: [79],
      status: ["fixed"],
    });
    expect(parse("status=active&scan=x").status).toEqual(["open", "confirmed"]);
    expect(parse("status=all").status).toEqual([]);
  });

  it("have a usual status, which is not a choice", () => {
    const inScan = { ...NO_FILTERS, scan: "x" };
    expect(shownStatus(NO_FILTERS)).toEqual(["open", "confirmed"]);
    expect(shownStatus(inScan)).toEqual([]);
    expect(chooseStatus(NO_FILTERS, ["open", "confirmed"])).toBeNull();
    expect(chooseStatus(NO_FILTERS, [])).toEqual([]);
    expect(chooseStatus(inScan, [])).toBeNull();
    expect(chooseStatus(inScan, ["open", "confirmed"])).toEqual(["open", "confirmed"]);
  });

  it("sends only text the API accepts", () => {
    expect(cleanQuery("  a\0b\ud800c ")).toBe("abc");
    expect(cleanQuery("é😀")).toBe("é😀");
    expect(cleanQuery("x".repeat(300))).toHaveLength(200);
  });

  it("tells a filtered list from the default one", () => {
    expect(isFiltered({ ...NO_FILTERS, page: 3, scan: "x" })).toBe(false);
    expect(isFiltered({ ...NO_FILTERS, status: ["open", "confirmed"] })).toBe(false);
    expect(isFiltered({ ...NO_FILTERS, status: ["open"] })).toBe(true);
    expect(isFiltered({ ...NO_FILTERS, status: [], scan: "x" })).toBe(false);
    expect(isFiltered({ ...NO_FILTERS, status: ["open", "confirmed"], scan: "x" })).toBe(true);
    expect(isFiltered({ ...NO_FILTERS, status: ["fixed"] })).toBe(true);
    expect(isFiltered({ ...NO_FILTERS, status: [] })).toBe(true);
    expect(isFiltered({ ...NO_FILTERS, severity: ["high"] })).toBe(true);
    expect(isFiltered({ ...NO_FILTERS, isNew: true })).toBe(true);
  });
});
